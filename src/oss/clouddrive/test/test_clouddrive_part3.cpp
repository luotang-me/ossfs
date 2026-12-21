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

TEST(CloudDriveApiTest, BatchMetaRefreshAllThreeProvidersAndSiblingPiggyback) {
  // 1. OneDrive POST /$batch: 5 expired siblings in /dir -> 1 batch HTTP call.
  //    f1: 304 unchanged, f2: 200 updated (invalidates read_cache), f3: 200
  //    renamed remotely (erased + rewalk -> ENOENT), f4: 404 deleted, f5: 304.
  {
    TempDirGuard rc_tmp("cd_bmeta_od");
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.drive_id = "drv-1";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.file_cache_ttl_sec = 1;
    cfg.read_cache = true;
    cfg.read_cache_dir = rc_tmp.path() + "/rc";
    cfg.batch_meta_refresh = true;
    cfg.batch_meta_refresh_max_size = 20;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache =
        std::make_shared<IdPathCache>(300ULL * 1000 * 1000, 80ULL * 1000);
    shared->id_cache->put("/", DriveItem{"root", "/", "", true, 0, {}, "r0"});
    shared->id_cache->put("/dir",
                          DriveItem{"dir-1", "dir", "root", true, 0, {}, "d0"});
    auto seed_od = [&](const std::string &id, const std::string &name,
                       uint64_t sz, const std::string &ver,
                       const std::string &etag) {
      DriveItem it{id, name, "dir-1", false, sz, {}, ver};
      it.etag = etag;
      shared->id_cache->put("/dir/" + name, it);
    };
    seed_od("id-1", "f1.txt", 10, "c:1", "\"e1\"");
    seed_od("id-2", "f2.txt", 20, "c:2", "\"e2\"");
    seed_od("id-3", "f3.txt", 30, "c:3", "\"e3\"");
    seed_od("id-4", "f4.txt", 40, "c:4", "\"e4\"");
    seed_od("id-5", "f5.txt", 50, "c:5", "\"e5\"");

    // Seed SparseReadCache for id-2 so version bump invalidates it.
    std::string rc_key2 =
        SparseReadCache::make_key(Provider::kOneDrive, "id-2", "c:2");
    std::string blk(20, 'A');
    ASSERT_EQ(shared->read_cache->write_aligned_blocks(
                  rc_key2, "id-2", 20, 0, blk.data(), blk.size()),
              0);

    // Expire file TTL (80 ms).
    sleep_us(100 * 1000);

    int batch_calls = 0;
    int child_lookups = 0;
    bool saw_if_none_match = false;
    auto fake = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPost &&
              req.url == "https://graph.microsoft.com/v1.0/$batch") {
            batch_calls++;
            saw_if_none_match =
                req.body.find("If-None-Match") != std::string::npos;
            auto doc = parse_json(req.body);
            auto reqs = doc["requests"];
            EXPECT_EQ(reqs.num_children(), 5u);
            std::string out = "{\"responses\":[";
            for (size_t i = 0; i < reqs.num_children(); i++) {
              if (i > 0) out += ',';
              std::string rid = json_str(reqs[i]["id"]);
              std::string u = json_str(reqs[i]["url"]);
              if (u.find("/items/id-1?") != std::string::npos ||
                  u.find("/items/id-5?") != std::string::npos) {
                out += "{\"id\":\"" + rid + "\",\"status\":304}";
              } else if (u.find("/items/id-2?") != std::string::npos) {
                out += "{\"id\":\"" + rid +
                       "\",\"status\":200,\"body\":{\"id\":\"id-2\","
                       "\"name\":\"f2.txt\",\"size\":222,\"file\":{},"
                       "\"cTag\":\"c:2-new\",\"eTag\":\"\\\"e2-new\\\"\","
                       "\"parentReference\":{\"id\":\"dir-1\"},"
                       "\"@microsoft.graph.downloadUrl\":\"https://cdn.example/f2\"}}";
              } else if (u.find("/items/id-3?") != std::string::npos) {
                out += "{\"id\":\"" + rid +
                       "\",\"status\":200,\"body\":{\"id\":\"id-3\","
                       "\"name\":\"f3-renamed.txt\",\"size\":30,\"file\":{},"
                       "\"cTag\":\"c:3\",\"eTag\":\"\\\"e3\\\"\","
                       "\"parentReference\":{\"id\":\"dir-1\"}}}";
              } else if (u.find("/items/id-4?") != std::string::npos) {
                out += "{\"id\":\"" + rid +
                       "\",\"status\":404,\"body\":{\"error\":{\"code\":\"itemNotFound\"}}}";
              }
            }
            out += "]}";
            resp.status = 200;
            resp.body = std::move(out);
            return 0;
          }
          if (req.url.find("/items/dir-1:/") != std::string::npos) {
            child_lookups++;
            resp.status = 404;
            return 0;
          }
          resp.status = 500;
          return 0;
        });
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(fake),
                                shared->download_urls);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    // Give fresh entries a long enough TTL so subsequent stats hit cache.
    // Re-wrap with longer TTL after seeding? Wait: 10ms TTL might expire on
    // slow hosts, so instead set dir_ttl=300s, file_ttl=5s, and call
    // revalidate_paths_batch or check right away — let's use 500ms TTL? No,
    // 10ms already elapsed and on put() it gets another 10ms; check immediately
    // or verify stat calls right here! Actually let's check within <1ms:
    struct stat st {};
    std::string etag;
    ASSERT_EQ(store.stat("/dir/f1.txt", &st, &etag), 0);
    EXPECT_EQ(st.st_size, 10);
    EXPECT_EQ(batch_calls, 1);
    EXPECT_TRUE(saw_if_none_match);

    // f2 and f5 were piggybacked into the same $batch -> 0 additional RPCs!
    ASSERT_EQ(store.stat("/dir/f2.txt", &st, &etag), 0);
    EXPECT_EQ(st.st_size, 222);
    EXPECT_EQ(etag, "c:2-new");
    ASSERT_EQ(store.stat("/dir/f5.txt", &st, &etag), 0);
    EXPECT_EQ(st.st_size, 50);
    EXPECT_EQ(batch_calls, 1);

    // f2's downloadUrl was pre-warmed and old SparseReadCache version evicted!
    std::string dl_url;
    EXPECT_TRUE(shared->download_urls->get("id-2", "c:2-new", &dl_url));
    EXPECT_EQ(dl_url, "https://cdn.example/f2");
    char check_buf[20];
    struct iovec ciov {
      check_buf, sizeof(check_buf)
    };
    EXPECT_EQ(shared->read_cache->read_to_iov(rc_key2, 20, 0, &ciov, 1),
              -ENOENT);

    // f3 (renamed remotely) and f4 (404 deleted) were erased from cache and
    // resolve as ENOENT on next lookup.
    EXPECT_EQ(store.stat("/dir/f3.txt", &st, nullptr), -ENOENT);
    EXPECT_EQ(store.stat("/dir/f4.txt", &st, nullptr), -ENOENT);
    EXPECT_EQ(child_lookups, 2);
  }

  // 2. Google Drive POST /batch/drive/v3: 4 expired siblings -> 1 multipart
  //    batch request with If-None-Match + resource_key + quota_user!
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "sec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.resource_key = "rk-item/rk-val";
    cfg.quota_user = "qu-batch";
    cfg.batch_meta_refresh = true;
    cfg.batch_meta_refresh_max_size = 50;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache =
        std::make_shared<IdPathCache>(300ULL * 1000 * 1000, 80ULL * 1000);
    shared->id_cache->put("/", DriveItem{"root", "/", "", true, 0, {}, "r0"});
    shared->id_cache->put("/gdir",
                          DriveItem{"gdir-1", "gdir", "root", true, 0, {}, "d0"});
    auto seed_gd = [&](const std::string &id, const std::string &name,
                       uint64_t sz, const std::string &ver,
                       const std::string &etag) {
      DriveItem it{id, name, "gdir-1", false, sz, {}, ver};
      it.etag = etag;
      shared->id_cache->put("/gdir/" + name, it);
    };
    seed_gd("gd-1", "g1.txt", 11, "m1", "\"ge1\"");
    seed_gd("gd-2", "g2.txt", 22, "m2", "\"ge2\"");
    seed_gd("gd-3", "g3.txt", 33, "m3", "\"ge3\"");
    seed_gd("gd-4", "g4.txt", 44, "m4", "\"ge4\"");
    sleep_us(100 * 1000);

    int batch_calls = 0;
    bool saw_headers = false;
    auto fake = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPost &&
              req.url.find("/batch/drive/v3") != std::string::npos) {
            batch_calls++;
            saw_headers =
                req.body.find("If-None-Match: \"ge1\"") != std::string::npos &&
                req.body.find("X-Goog-Drive-Resource-Keys: rk-item/rk-val") !=
                    std::string::npos &&
                req.body.find("quotaUser=qu-batch") != std::string::npos;
            // Parse Content-ID -> file id order from request body.
            std::string rb = "resp_boundary_gd";
            std::string body;
            for (int k = 0; k < 4; k++) {
              std::string cid_tag = "Content-ID: <" + std::to_string(k) + ">";
              size_t p = req.body.find(cid_tag);
              EXPECT_NE(p, std::string::npos);
              size_t next_p = req.body.find("Content-ID:", p + 10);
              std::string slice = req.body.substr(
                  p, next_p == std::string::npos ? std::string::npos
                                                 : next_p - p);
              body += "--" + rb + "\r\nContent-Type: application/http\r\n"
                      "Content-ID: <response-" + std::to_string(k) +
                      ">\r\n\r\n";
              if (slice.find("/files/gd-1?") != std::string::npos ||
                  slice.find("/files/gd-4?") != std::string::npos) {
                body += "HTTP/1.1 304 Not Modified\r\n\r\n";
              } else if (slice.find("/files/gd-2?") != std::string::npos) {
                body += "HTTP/1.1 200 OK\r\nETag: \"ge2-new\"\r\n"
                        "Content-Type: application/json\r\n\r\n"
                        "{\"id\":\"gd-2\",\"name\":\"g2.txt\","
                        "\"mimeType\":\"application/octet-stream\","
                        "\"size\":\"2222\",\"md5Checksum\":\"m2-new\","
                        "\"parents\":[\"gdir-1\"],\"trashed\":false}\r\n";
              } else if (slice.find("/files/gd-3?") != std::string::npos) {
                body += "HTTP/1.1 404 Not Found\r\n\r\n{}\r\n";
              }
            }
            body += "--" + rb + "--\r\n";
            resp.status = 200;
            resp.headers.push_back(
                {"Content-Type", "multipart/mixed; boundary=" + rb});
            resp.body = std::move(body);
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(fake));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    struct stat st {};
    std::string etag;
    ASSERT_EQ(store.stat("/gdir/g1.txt", &st, &etag), 0);
    EXPECT_EQ(st.st_size, 11);
    EXPECT_EQ(batch_calls, 1);
    EXPECT_TRUE(saw_headers);

    ASSERT_EQ(store.stat("/gdir/g2.txt", &st, &etag), 0);
    EXPECT_EQ(st.st_size, 2222);
    EXPECT_EQ(etag, "m2-new");
    ASSERT_EQ(store.stat("/gdir/g4.txt", &st, &etag), 0);
    EXPECT_EQ(st.st_size, 44);
    EXPECT_EQ(batch_calls, 1);

    // g3 was 404 -> evicted from cache.
    DriveItem tmp_it;
    EXPECT_FALSE(shared->id_cache->get("/gdir/g3.txt", &tmp_it));
  }

  // 3. Baidu Netdisk filemetas batch revalidation: 4 expired siblings ->
  //    1 filemetas RPC, preserves local_content_md5, warms dlink, erases missing.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "cid";
    cfg.client_secret = "sec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.batch_meta_refresh = true;
    cfg.batch_meta_refresh_max_size = 100;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache =
        std::make_shared<IdPathCache>(300ULL * 1000 * 1000, 80ULL * 1000);
    shared->id_cache->put("/", DriveItem{"/", "/", "", true, 0, {}, "", 1});
    shared->id_cache->put("/bdir",
                          DriveItem{"/bdir", "bdir", "/", true, 0, {}, "", 2});
    auto seed_bd = [&](uint64_t fsid, const std::string &name, uint64_t sz,
                       const std::string &md5, const std::string &local_md5) {
      DriveItem it{"/bdir/" + name, name, "/bdir", false, sz, {}, md5, fsid};
      it.content_hash = md5;
      it.local_content_md5 = local_md5;
      shared->id_cache->put("/bdir/" + name, it);
    };
    seed_bd(101, "b1.bin", 5000000, "obf1", "realmd5-1");
    seed_bd(102, "b2.bin", 200, "md5-2", "");
    seed_bd(103, "b3.bin", 300, "md5-3", "");
    seed_bd(104, "b4.bin", 400, "md5-4", "");
    sleep_us(100 * 1000);

    int filemetas_calls = 0;
    auto fake = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) -> int {
          if (req.url.find("method=filemetas") != std::string::npos) {
            filemetas_calls++;
            resp.status = 200;
            resp.body =
                R"({"errno":0,"list":[)"
                R"({"fs_id":101,"path":"/bdir/b1.bin","filename":"b1.bin","isdir":0,"size":5000000,"server_mtime":1700000001,"md5":"obf1","dlink":"https://d.pcs.baidu.com/dl1"},)"
                R"({"fs_id":102,"path":"/bdir/b2.bin","filename":"b2.bin","isdir":0,"size":200,"server_mtime":1700000002,"md5":"md5-2","dlink":"https://d.pcs.baidu.com/dl2"},)"
                R"({"fs_id":103,"path":"/bdir/b3.bin","filename":"b3.bin","isdir":0,"size":333,"server_mtime":1700000003,"md5":"md5-3-new","dlink":"https://d.pcs.baidu.com/dl3"})"
                R"(]})";
            return 0;
          }
          resp.status = 500;
          return 0;
        });
    auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(fake),
                                   shared->download_urls);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    struct stat st {};
    std::string etag;
    ASSERT_EQ(store.stat("/bdir/b1.bin", &st, &etag), 0);
    EXPECT_EQ(st.st_size, 5000000);
    EXPECT_EQ(filemetas_calls, 1);

    // b1 preserved local_content_md5 and warmed raw dlink!
    DriveItem b1_cached;
    ASSERT_TRUE(shared->id_cache->get("/bdir/b1.bin", &b1_cached));
    EXPECT_EQ(b1_cached.local_content_md5, "realmd5-1");
    std::string raw_dl;
    EXPECT_TRUE(
        shared->download_urls->get("raw:/bdir/b1.bin", "obf1", &raw_dl));

    // b2 and b3 served straight from cache (0 extra RPCs).
    ASSERT_EQ(store.stat("/bdir/b2.bin", &st, &etag), 0);
    EXPECT_EQ(st.st_size, 200);
    ASSERT_EQ(store.stat("/bdir/b3.bin", &st, &etag), 0);
    EXPECT_EQ(st.st_size, 333);
    EXPECT_EQ(etag, "md5-3-new");
    EXPECT_EQ(filemetas_calls, 1);

    // b4 omitted from filemetas -> evicted.
    DriveItem b4_cached;
    EXPECT_FALSE(shared->id_cache->get("/bdir/b4.bin", &b4_cached));
  }
}

TEST(CloudDriveApiTest, ConcurrentCrossDirBatchMetaCoalescing) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.refresh_token = "rt";
  cfg.drive_id = "drv-1";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.batch_meta_refresh = true;
  cfg.batch_meta_refresh_max_size = 20;
  cfg.batch_meta_refresh_coalesce_ms = 30;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);
  shared->id_cache =
      std::make_shared<IdPathCache>(300ULL * 1000 * 1000, 80ULL * 1000);
  shared->id_cache->put("/", DriveItem{"root", "/", "", true, 0, {}, "r0"});
  for (int i = 1; i <= 4; i++) {
    std::string d = "/d" + std::to_string(i);
    std::string did = "dir-" + std::to_string(i);
    shared->id_cache->put(d, DriveItem{did, "d" + std::to_string(i), "root",
                                       true, 0, {}, "dv"});
    DriveItem it{"item-" + std::to_string(i), "f.txt", did, false,
                 static_cast<uint64_t>(i * 100), {}, "v" + std::to_string(i)};
    it.etag = "\"e" + std::to_string(i) + "\"";
    shared->id_cache->put(d + "/f.txt", it);
  }
  sleep_us(100 * 1000);

  std::atomic<int> batch_calls{0};
  std::atomic<int> total_subreqs{0};
  auto make_store = [&]() {
    auto fake = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPost &&
              req.url == "https://graph.microsoft.com/v1.0/$batch") {
            batch_calls.fetch_add(1);
            auto doc = parse_json(req.body);
            auto reqs = doc["requests"];
            total_subreqs.fetch_add(static_cast<int>(reqs.num_children()));
            std::string out = "{\"responses\":[";
            for (size_t i = 0; i < reqs.num_children(); i++) {
              if (i > 0) out += ',';
              out += "{\"id\":\"" + json_str(reqs[i]["id"]) +
                     "\",\"status\":304}";
            }
            out += "]}";
            resp.status = 200;
            resp.body = std::move(out);
            return 0;
          }
          resp.status = 500;
          return 0;
        });
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(fake),
                                shared->download_urls);
    return std::make_unique<CloudDriveStore>(shared, std::move(api),
                                             ObjStoreOptions{});
  };

  // Launch 4 threads simultaneously stat'ing 4 expired files in 4 different dirs.
  std::vector<std::thread> threads;
  std::atomic<int> ok_count{0};
  for (int i = 1; i <= 4; i++) {
    threads.emplace_back([&, i]() {
      auto st_store = make_store();
      struct stat st {};
      if (st_store->stat("/d" + std::to_string(i) + "/f.txt", &st, nullptr) ==
              0 &&
          st.st_size == i * 100) {
        ok_count.fetch_add(1);
      }
    });
  }
  for (auto &th : threads) th.join();

  EXPECT_EQ(ok_count.load(), 4);
  // All 4 concurrent cross-dir stat calls coalesced into 1 (at most 2 under
  // extreme scheduler jitter) batch request instead of 4 individual calls!
  EXPECT_LE(batch_calls.load(), 2);
  EXPECT_EQ(total_subreqs.load(), 4);
}

TEST(CloudDriveApiTest, AsyncSiblingBatchRefreshAndCompleteDirDirTtl) {
  INIT_PHOTON();
  // 1. With batch_meta_refresh_async_siblings=true on OneDrive, foreground stat
  //    of 1 expired file issues 1 single GET /items/{id} (never waiting on a
  //    slow /$batch), while expired siblings are refreshed asynchronously in
  //    background via POST /$batch.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.drive_id = "drv-1";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.batch_meta_refresh = true;
    cfg.batch_meta_refresh_max_size = 20;
    cfg.batch_meta_refresh_async_siblings = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache =
        std::make_shared<IdPathCache>(300ULL * 1000 * 1000, 60ULL * 1000);
    shared->id_cache->put("/", DriveItem{"root", "/", "", true, 0, {}, "r0"});
    shared->id_cache->put("/dir",
                          DriveItem{"dir-1", "dir", "root", true, 0, {}, "d0"});
    auto seed = [&](const std::string &id, const std::string &name,
                    uint64_t sz, const std::string &ver,
                    const std::string &etag) {
      DriveItem it{id, name, "dir-1", false, sz, {}, ver};
      it.etag = etag;
      shared->id_cache->put("/dir/" + name, it);
    };
    seed("id-1", "f1.txt", 10, "c:1", "\"e1\"");
    seed("id-2", "f2.txt", 20, "c:2", "\"e2\"");
    seed("id-3", "f3.txt", 30, "c:3", "\"e3\"");
    sleep_us(80 * 1000);

    std::atomic<int> single_get_calls{0};
    std::atomic<int> bg_batch_calls{0};
    std::atomic<int> bg_batch_items{0};
    auto fake = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kGet &&
              req.url.find("/items/id-1?") != std::string::npos) {
            single_get_calls.fetch_add(1);
            resp.status = 304;
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url == "https://graph.microsoft.com/v1.0/$batch") {
            // Simulate slow OneDrive Personal /$batch (40ms) to prove
            // foreground stat did not block on it.
            sleep_us(40 * 1000);
            bg_batch_calls.fetch_add(1);
            auto doc = parse_json(req.body);
            auto reqs = doc["requests"];
            bg_batch_items.fetch_add(static_cast<int>(reqs.num_children()));
            std::string out = "{\"responses\":[";
            for (size_t i = 0; i < reqs.num_children(); i++) {
              if (i > 0) out += ',';
              std::string rid = json_str(reqs[i]["id"]);
              std::string u = json_str(reqs[i]["url"]);
              if (u.find("/items/id-2?") != std::string::npos) {
                out += "{\"id\":\"" + rid +
                       "\",\"status\":200,\"body\":{\"id\":\"id-2\","
                       "\"name\":\"f2.txt\",\"size\":222,\"file\":{},"
                       "\"cTag\":\"c:2-new\",\"eTag\":\"\\\"e2-new\\\"\","
                       "\"parentReference\":{\"id\":\"dir-1\"}}}";
              } else {
                out += "{\"id\":\"" + rid + "\",\"status\":304}";
              }
            }
            out += "]}";
            resp.status = 200;
            resp.body = std::move(out);
            return 0;
          }
          resp.status = 500;
          return 0;
        });
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(fake),
                                shared->download_urls);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    struct stat st {};
    ASSERT_EQ(store.stat("/dir/f1.txt", &st, nullptr), 0);
    EXPECT_EQ(st.st_size, 10);
    EXPECT_EQ(single_get_calls.load(), 1);
    // Background /$batch has NOT blocked the foreground stat return!
    EXPECT_EQ(bg_batch_calls.load(), 0);

    // Wait for background sibling batch to complete.
    for (int i = 0; i < 40 && bg_batch_calls.load() == 0; i++) {
      sleep_us(10 * 1000);
    }
    EXPECT_EQ(bg_batch_calls.load(), 1);
    EXPECT_EQ(bg_batch_items.load(), 2);  // id-2 and id-3 only (not id-1)

    // Subsequent stat of f2.txt hits refreshed cache with 0 extra RPCs.
    ASSERT_EQ(store.stat("/dir/f2.txt", &st, nullptr), 0);
    EXPECT_EQ(st.st_size, 222);
    EXPECT_EQ(single_get_calls.load(), 1);
    EXPECT_EQ(bg_batch_calls.load(), 1);
  }

  // 2. IdPathCache::complete_dirs_ uses dir_ttl_us_ (not short file_ttl_us_),
  //    never returns false kNegative for expired existing files, and delta-
  //    backed snapshots preserve retained entries instead of wiping to 0.
  {
    TempDirGuard tmp("cd_cdir_ttl");
    IdPathCache cache(/*dir_ttl_us=*/300ULL * 1000 * 1000,
                      /*file_ttl_us=*/50ULL * 1000, /*max_entries=*/1000,
                      /*retain_expired=*/true, /*case_insensitive=*/true);
    cache.put("/", DriveItem{"root", "/", "", true, 0, {}, "r0"});
    DriveItem sub{"sub-1", "sub", "root", true, 0, {}, "s0"};
    DriveItem f1{"f-1", "Keep.mp4", "root", false, 1234, {}, "v1"};
    f1.etag = "\"e1\"";
    ASSERT_TRUE(cache.sync_dir_children("/", {sub, f1}));
    DriveItem sub2{"sub-2", "nested", "sub-1", true, 0, {}, "s2"};
    ASSERT_TRUE(cache.sync_dir_children("/sub", {sub2}));

    sleep_us(80 * 1000);  // Past file_ttl (50ms), well inside dir_ttl (300s).

    // Absent child under "/" is STILL negative (0 remote 404s) for dir_ttl_us_.
    DriveItem got;
    EXPECT_EQ(cache.lookup("/missing.mp4", &got),
              IdPathCache::LookupStatus::kNegative);
    // Existing expired file MUST return kMiss (NOT false kNegative!), both
    // exact-case and case-insensitive, so resolve_path revalidates via get_stale.
    EXPECT_EQ(cache.lookup("/Keep.mp4", &got),
              IdPathCache::LookupStatus::kMiss);
    EXPECT_EQ(cache.lookup("/keep.mp4", &got),
              IdPathCache::LookupStatus::kMiss);
    ASSERT_TRUE(cache.get_stale("/Keep.mp4", &got));
    EXPECT_EQ(got.id, "f-1");

    // Directory containing only subdirs stays complete for full dir_ttl_us_.
    std::vector<DriveItem> listed;
    EXPECT_TRUE(cache.list_complete_dir("/sub", &listed));
    EXPECT_EQ(listed.size(), 1u);

    // Delta-backed snapshot preserves retained expired entries + complete_dirs.
    const std::string snap = tmp.path() + "/meta.bin";
    ASSERT_EQ(
        cache.save_snapshot(snap, Provider::kOneDrive, "scope-od", "delta-tok"),
        0);
    IdPathCache reloaded(300ULL * 1000 * 1000, 50ULL * 1000);
    std::string tok;
    int loaded =
        reloaded.load_snapshot(snap, Provider::kOneDrive, "scope-od", 3600,
                               /*allow_delta_resume=*/true, &tok);
    EXPECT_EQ(loaded, 4);
    EXPECT_EQ(tok, "delta-tok");
    EXPECT_TRUE(reloaded.list_complete_dir("/sub", &listed));
  }
}

TEST(CloudDriveMockServerTest, AdaptiveDoublingPrefetchStreamingSeekAndLowAmp) {
  INIT_PHOTON();
  TempDirGuard staging("cd_adapt_pf");
  MockCloudHttpServer server(Provider::kGoogleDrive);

  // Build a deterministic 56 MiB file (> prefetch_chunk_size = 8 MiB, large
  // enough for prefetch_window_size/2 to exceed 16 MiB on sustained streaming).
  constexpr size_t kMiB = 1024ULL * 1024;
  constexpr size_t kFileSize = 56 * kMiB;
  std::string payload(kFileSize, '\0');
  for (size_t i = 0; i < kFileSize; i += 4096) {
    uint8_t v = static_cast<uint8_t>((i / 4096) & 0xFF);
    memset(&payload[i], v, 4096);
  }
  server.add_node({"id-big", "big.bin", "root-id", false, false, payload,
                   "v-big"});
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
  cfg.adaptive_prefetch = true;
  cfg.adaptive_prefetch_initial_size = 2 * kMiB;
  cfg.adaptive_prefetch_max_size = 32 * kMiB;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  ObjStoreOptions store_opts;
  store_opts.request_timeout_us = 10ULL * 1000 * 1000;
  store_opts.cloud_drive_shared = make_cloud_drive_shared(cfg);

  auto bg_env = std::make_unique<BGVCpuObjStoreEnv>();
  auto *executor = new photon::Executor(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE,
                                        {}, EXECUTOR_QUEUE_OPTION);
  IObjStore *store = executor->perform(
      [&]() { return new_obj_store("", "", store_opts); });
  bg_env->add_obj_store_env(executor, store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.temp_dir = staging.path();
  fs_opts.temp_dir_free_bytes = 64ULL * 1024 * 1024;
  fs_opts.attr_timeout = 60;
  fs_opts.enable_admin_server = false;
  fs_opts.prefetch_chunk_size = 8 * kMiB;
  fs_opts.cache_refill_unit = 1 * kMiB;
  fs_opts.prefetch_concurrency = 8;
  fs_opts.prefetch_concurrency_per_file = 4;
  fs_opts.memory_data_cache_size = 192 * kMiB;

  BackgroundVCpuEnv bg{};
  bg.bg_obj_store_env = bg_env.get();
  auto fs = std::make_unique<OssFs>(fs_opts, bg);
  ASSERT_EQ(fs->init(), 0);

  uint64_t nid = 0;
  struct stat st {};
  ASSERT_EQ(fs->lookup(kMountPointNodeId, "big.bin", &nid, &st), 0);
  ASSERT_EQ(static_cast<size_t>(st.st_size), kFileSize);

  // Subtest A: Short sequential read (512 KiB) must NOT over-prefetch 8-32 MiB;
  // it should fetch only 1 MiB (foreground) + 2 MiB (Wave 1) = 3 MiB total.
  server.clear_recorded_ranges();
  {
    void *fh = nullptr;
    bool keep = false;
    ASSERT_EQ(fs->open(nid, O_RDONLY, &fh, &keep), 0);
    for (int i = 0; i < 4; i++) {
      off_t off = static_cast<off_t>(i * 128 * 1024);
      std::string got =
          read_fs_range_open(fs.get(), nid, fh, off, 128 * 1024);
      ASSERT_EQ(got.size(), 128u * 1024u);
      ASSERT_EQ(memcmp(got.data(), payload.data() + off, got.size()), 0);
    }
    ASSERT_EQ(fs->release(nid, fh), 0);
  }
  {
    auto ranges = server.recorded_ranges();
    uint64_t total_fetched = 0;
    for (const auto &rg : ranges) total_fetched += rg.second;
    // Only [0, 1M) + [1M, 3M) = 3 MiB (strictly <= 4 MiB, far below fixed 8+ MiB).
    EXPECT_LE(total_fetched, 4 * kMiB);
    EXPECT_GE(total_fetched, 1 * kMiB);
  }

  // Subtest B: Full 36 MiB sequential stream on a fresh handle (force drop
  // cache by reading another offset or re-mounting — easiest: re-open fresh
  // file added as big2.bin so memory cache starts completely cold!).
  server.add_node({"id-big2", "big2.bin", "root-id", false, false, payload,
                   "v-big2"});
  uint64_t nid2 = 0;
  ASSERT_EQ(fs->lookup(kMountPointNodeId, "big2.bin", &nid2, &st), 0);
  server.clear_recorded_ranges();
  {
    void *fh = nullptr;
    bool keep = false;
    ASSERT_EQ(fs->open(nid2, O_RDONLY, &fh, &keep), 0);
    constexpr size_t kReadStep = 256 * 1024;
    for (size_t off = 0; off < kFileSize; off += kReadStep) {
      std::string got = read_fs_range_open(fs.get(), nid2, fh,
                                           static_cast<off_t>(off), kReadStep);
      ASSERT_EQ(got.size(), kReadStep);
      ASSERT_EQ(memcmp(got.data(), payload.data() + off, kReadStep), 0)
          << "mismatch at offset " << off;
    }
    ASSERT_EQ(fs->release(nid2, fh), 0);
  }
  {
    auto ranges = server.recorded_ranges();
    uint64_t max_len = 0;
    bool saw_2m = false, saw_4m = false, saw_8m = false, saw_ge_16m = false;
    for (const auto &rg : ranges) {
      max_len = std::max(max_len, rg.second);
      if (rg.second == 2 * kMiB) saw_2m = true;
      if (rg.second == 4 * kMiB) saw_4m = true;
      if (rg.second == 8 * kMiB) saw_8m = true;
      if (rg.second >= 16 * kMiB) saw_ge_16m = true;
    }
    EXPECT_TRUE(saw_2m);
    EXPECT_TRUE(saw_4m);
    EXPECT_TRUE(saw_8m);
    EXPECT_TRUE(saw_ge_16m);
    EXPECT_GE(max_len, 16 * kMiB);
    // 56 MiB covered in very few Range GETs (1M + 2M + 4M + 8M + 16M + 16M + 9M <= 10!).
    EXPECT_LE(ranges.size(), 10u);
  }

  // Subtest C: Seek resets adaptive chunk size back down to initial (2 MiB).
  server.add_node({"id-big3", "big3.bin", "root-id", false, false, payload,
                   "v-big3"});
  uint64_t nid3 = 0;
  ASSERT_EQ(fs->lookup(kMountPointNodeId, "big3.bin", &nid3, &st), 0);
  {
    void *fh = nullptr;
    bool keep = false;
    ASSERT_EQ(fs->open(nid3, O_RDONLY, &fh, &keep), 0);
    constexpr size_t kReadStep = 256 * 1024;
    // Ramp up sequential reads over first 10 MiB (chunk grows past 2M -> 4M -> 8M).
    for (size_t off = 0; off < 10 * kMiB; off += kReadStep) {
      std::string got = read_fs_range_open(fs.get(), nid3, fh,
                                           static_cast<off_t>(off), kReadStep);
      ASSERT_EQ(got.size(), kReadStep);
    }
    // Wait briefly for in-flight prefetches, then clear recorded ranges and
    // seek forward to 28 MiB reading only 512 KiB.
    photon::thread_usleep(50 * 1000);
    server.clear_recorded_ranges();
    for (int i = 0; i < 2; i++) {
      off_t off = static_cast<off_t>(28 * kMiB + i * kReadStep);
      std::string got = read_fs_range_open(fs.get(), nid3, fh, off, kReadStep);
      ASSERT_EQ(got.size(), kReadStep);
      ASSERT_EQ(memcmp(got.data(), payload.data() + off, kReadStep), 0);
    }
    ASSERT_EQ(fs->release(nid3, fh), 0);
  }
  {
    auto ranges = server.recorded_ranges();
    uint64_t post_seek_total = 0;
    for (const auto &rg : ranges) {
      if (rg.first >= 28 * kMiB) post_seek_total += rg.second;
    }
    // After seek, chunk size reset to 2 MiB -> fetched <= 3 MiB (1M + 2M), NOT 8-16M!
    EXPECT_LE(post_seek_total, 4 * kMiB);
  }

  fs.reset();
  bg_env.reset();
}

TEST(CloudDriveMockServerTest, CrossBlockRefillNoEnospcAndCloseCancelsPrefetch) {
  INIT_PHOTON();
  constexpr size_t kMiB = 1024ULL * 1024;
  constexpr size_t kFileSize = 16 * kMiB;
  std::string payload(kFileSize, '\0');
  for (size_t i = 0; i < kFileSize; i += 4096) {
    memset(&payload[i], static_cast<uint8_t>((i / 4096) & 0xFF), 4096);
  }

  // 1. Fresh handle reading an unaligned / cross-1-MiB-block range (1.5 MiB,
  //    length 1.25 MiB -> spans blocks 1 and 2) MUST expand BlockCache blocks
  //    on demand instead of failing with -ENOSPC and bypassing RAM cache.
  {
    TempDirGuard staging("cd_xblk_refill");
    MockCloudHttpServer server(Provider::kGoogleDrive);
    server.add_node({"id-vid", "video.mp4", "root-id", false, false, payload,
                     "v-vid"});
    uint16_t port = server.start();
    ASSERT_NE(port, 0);

    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "sec";
    cfg.refresh_token = "rt";
    cfg.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
    cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port) + "/drive/v3";
    cfg.upload_base_url =
        "http://127.0.0.1:" + std::to_string(port) + "/upload/drive/v3";
    cfg.tls_verify = false;
    cfg.read_cache = false;  // isolate OssCachedReader BlockCache path
    cfg.adaptive_prefetch = true;
    cfg.adaptive_prefetch_initial_size = 2 * kMiB;
    cfg.adaptive_prefetch_max_size = 8 * kMiB;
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
    fs_opts.prefetch_chunk_size = 8 * kMiB;
    fs_opts.cache_refill_unit = 1 * kMiB;
    fs_opts.cache_block_size = 1 * kMiB;
    fs_opts.prefetch_concurrency = 4;
    fs_opts.prefetch_concurrency_per_file = 4;
    fs_opts.memory_data_cache_size = 64 * kMiB;

    BackgroundVCpuEnv bg{};
    bg.bg_obj_store_env = bg_env.get();
    auto fs = std::make_unique<OssFs>(fs_opts, bg);
    ASSERT_EQ(fs->init(), 0);

    uint64_t nid = 0;
    struct stat st {};
    ASSERT_EQ(fs->lookup(kMountPointNodeId, "video.mp4", &nid, &st), 0);
    ASSERT_EQ(static_cast<size_t>(st.st_size), kFileSize);

    server.clear_recorded_ranges();
    void *fh = nullptr;
    bool keep = false;
    ASSERT_EQ(fs->open(nid, O_RDONLY, &fh, &keep), 0);

    // Exact cross-block offset (1.5 MiB) & size (1.25 MiB) observed on live
    // OneDrive video playback that previously hit -ENOSPC in BlockCacheStore.
    constexpr off_t kCrossOff = 1536 * 1024;
    constexpr size_t kCrossLen = 1280 * 1024;
    std::string first;
    first.reserve(kCrossLen);
    ASSERT_EQ(fs->read(nid, fh, kCrossLen, kCrossOff,
                       [&](void *buf, size_t n) {
                         first.append(static_cast<char *>(buf), n);
                       }),
              static_cast<ssize_t>(kCrossLen));
    ASSERT_EQ(first.size(), kCrossLen);
    ASSERT_EQ(memcmp(first.data(), payload.data() + kCrossOff, kCrossLen), 0);
    EXPECT_EQ(server.recorded_ranges().size(), 1u);

    // Second read of the exact same range MUST hit OssCachedReader RAM cache
    // (0 additional remote Range GETs), proving fill_range succeeded without
    // falling back to uncached direct_get.
    server.clear_recorded_ranges();
    std::string second;
    second.reserve(kCrossLen);
    ASSERT_EQ(fs->read(nid, fh, kCrossLen, kCrossOff,
                       [&](void *buf, size_t n) {
                         second.append(static_cast<char *>(buf), n);
                       }),
              static_cast<ssize_t>(kCrossLen));
    ASSERT_EQ(second.size(), kCrossLen);
    ASSERT_EQ(memcmp(second.data(), payload.data() + kCrossOff, kCrossLen), 0);
    EXPECT_TRUE(server.recorded_ranges().empty());

    ASSERT_EQ(fs->release(nid, fh), 0);
    fs.reset();
    bg_env.reset();
  }

  // 1b. random_refill_unit=1 MiB overrides read_cache_block_size=256 KiB so a
  //     cold 256 KiB seek fetches a full 1 MiB refill in 1 RTT (preventing the
  //     256 KiB -> 512 KiB serial staircase on high-TTFB CDNs).
  {
    TempDirGuard staging("cd_rru_1m");
    MockCloudHttpServer server(Provider::kGoogleDrive);
    server.add_node({"id-vid2", "video2.mp4", "root-id", false, false, payload,
                     "v-vid2"});
    uint16_t port = server.start();
    ASSERT_NE(port, 0);

    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "sec";
    cfg.refresh_token = "rt";
    cfg.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
    cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port) + "/drive/v3";
    cfg.upload_base_url =
        "http://127.0.0.1:" + std::to_string(port) + "/upload/drive/v3";
    cfg.tls_verify = false;
    cfg.read_cache = false;
    cfg.read_cache_block_size = 256 * 1024;
    cfg.random_refill_unit = 1 * kMiB;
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
    EXPECT_EQ(store->preferred_random_refill_unit(), 1 * kMiB);
    bg_env->add_obj_store_env(executor, store);

    OssFsOptions fs_opts;
    fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
    fs_opts.temp_dir = staging.path();
    fs_opts.temp_dir_free_bytes = 64ULL * 1024 * 1024;
    fs_opts.attr_timeout = 60;
    fs_opts.enable_admin_server = false;
    fs_opts.prefetch_chunk_size = 8 * kMiB;
    fs_opts.cache_refill_unit = 1 * kMiB;
    fs_opts.cache_block_size = 1 * kMiB;
    fs_opts.prefetch_concurrency = 4;
    fs_opts.prefetch_concurrency_per_file = 4;
    fs_opts.memory_data_cache_size = 64 * kMiB;

    BackgroundVCpuEnv bg{};
    bg.bg_obj_store_env = bg_env.get();
    auto fs = std::make_unique<OssFs>(fs_opts, bg);
    ASSERT_EQ(fs->init(), 0);

    uint64_t nid = 0;
    struct stat st {};
    ASSERT_EQ(fs->lookup(kMountPointNodeId, "video2.mp4", &nid, &st), 0);

    server.clear_recorded_ranges();
    void *fh = nullptr;
    bool keep = false;
    ASSERT_EQ(fs->open(nid, O_RDONLY, &fh, &keep), 0);

    // Cold seek to 4 MiB reading 256 KiB -> fetches full 1 MiB in 1 RTT, so
    // the immediately following 256 KiB at 4 MiB + 256 KiB hits RAM (0 extra RTTs).
    std::string a;
    ASSERT_EQ(fs->read(nid, fh, 256 * 1024, 4 * kMiB,
                       [&](void *buf, size_t n) {
                         a.append(static_cast<char *>(buf), n);
                       }),
              static_cast<ssize_t>(256 * 1024));
    ASSERT_EQ(server.recorded_ranges().size(), 1u);
    EXPECT_EQ(server.recorded_ranges()[0].second, 1 * kMiB);

    server.clear_recorded_ranges();
    std::string b;
    ASSERT_EQ(fs->read(nid, fh, 256 * 1024, 4 * kMiB + 256 * 1024,
                       [&](void *buf, size_t n) {
                         b.append(static_cast<char *>(buf), n);
                       }),
              static_cast<ssize_t>(256 * 1024));
    EXPECT_TRUE(server.recorded_ranges().empty());
    ASSERT_EQ(memcmp(b.data(), payload.data() + 4 * kMiB + 256 * 1024,
                     256 * 1024),
              0);

    ASSERT_EQ(fs->release(nid, fh), 0);
    fs.reset();
    bg_env.reset();
  }

  // 2. Cooperative CancelToken aborts slow in-flight background prefetch
  //    promptly on handle release AND on seek (reset_prefetch).
  {
    TempDirGuard staging("cd_cancel_pf");
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.drive_id = "drv-1";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.read_cache = false;
    cfg.adaptive_prefetch = true;
    cfg.adaptive_prefetch_initial_size = 2 * kMiB;
    cfg.adaptive_prefetch_max_size = 8 * kMiB;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", DriveItem{"root", "/", "", true, 0, {}, "r0"});
    DriveItem vid{"id-slow", "slow.mp4", "root", false, kFileSize, {}, "v-slow"};
    vid.etag = "\"e-slow\"";
    shared->id_cache->put("/slow.mp4", vid);
    shared->id_cache->mark_dir_complete("/");
    shared->download_urls->put("id-slow", "v-slow",
                               "https://cdn.example/slow.mp4", 600);

    std::atomic<int> bg_started{0};
    std::atomic<int> bg_saw_token{0};
    std::atomic<int> bg_cancelled{0};

    class SlowCancelTransport : public IHttpTransport {
     public:
      SlowCancelTransport(const std::string *data, std::atomic<int> *started,
                          std::atomic<int> *saw_tok, std::atomic<int> *cancelled)
          : data_(data),
            started_(started),
            saw_tok_(saw_tok),
            cancelled_(cancelled) {}

      int send(HttpRequest &req, HttpResponse &resp) override {
        resp.clear();
        if (req.url.find("/drives/drv-1/root") != std::string::npos) {
          resp.status = 200;
          resp.body = R"({"id":"root","name":"root","folder":{}})";
          return 0;
        }
        std::string rh;
        for (const auto &h : req.headers) {
          if (strcasecmp(h.name.c_str(), "Range") == 0) {
            rh = h.value;
            break;
          }
        }
        uint64_t rstart = 0, rend = 0;
        if (sscanf(rh.c_str(), "bytes=%llu-%llu",
                   reinterpret_cast<unsigned long long *>(&rstart),
                   reinterpret_cast<unsigned long long *>(&rend)) != 2 ||
            rend < rstart || rend >= data_->size()) {
          resp.status = 400;
          return 0;
        }
        const uint64_t rlen = rend - rstart + 1;
        // Background prefetch requests cover [1 MiB, 3 MiB) (is_background or
        // rstart == 1 MiB). Wait up to 2s unless cancelled via CancelToken.
        if (rstart == 1 * kMiB) {
          started_->fetch_add(1, std::memory_order_release);
          if (req.cancel_token) {
            saw_tok_->fetch_add(1, std::memory_order_release);
          }
          for (int i = 0; i < 100; ++i) {
            if (req.cancel_token && req.cancel_token->is_cancelled()) {
              cancelled_->fetch_add(1, std::memory_order_release);
              return -ECANCELED;
            }
            sleep_us(20 * 1000);
          }
        }
        resp.status = 206;
        if (req.sink) {
          req.sink->reset();
          ssize_t w = req.sink->write(data_->data() + rstart, rlen);
          if (w < 0) return static_cast<int>(w);
          resp.sink_bytes = static_cast<uint64_t>(w);
        } else {
          resp.body.assign(data_->data() + rstart, rlen);
        }
        return 0;
      }

     private:
      const std::string *data_;
      std::atomic<int> *started_;
      std::atomic<int> *saw_tok_;
      std::atomic<int> *cancelled_;
    };

    auto bg_env = std::make_unique<BGVCpuObjStoreEnv>();
    auto *executor = new photon::Executor(
        OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE, {}, EXECUTOR_QUEUE_OPTION);
    IObjStore *store = executor->perform([&]() -> IObjStore * {
      auto tr = std::make_unique<SlowCancelTransport>(
          &payload, &bg_started, &bg_saw_token, &bg_cancelled);
      auto api = new_onedrive_api(cfg, shared->tokens, std::move(tr),
                                  shared->download_urls);
      return new CloudDriveStore(shared, std::move(api), ObjStoreOptions{});
    });
    bg_env->add_obj_store_env(executor, store);

    OssFsOptions fs_opts;
    fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
    fs_opts.temp_dir = staging.path();
    fs_opts.temp_dir_free_bytes = 64ULL * 1024 * 1024;
    fs_opts.attr_timeout = 60;
    fs_opts.enable_admin_server = false;
    fs_opts.prefetch_chunk_size = 8 * kMiB;
    fs_opts.cache_refill_unit = 1 * kMiB;
    fs_opts.cache_block_size = 1 * kMiB;
    fs_opts.prefetch_concurrency = 4;
    fs_opts.prefetch_concurrency_per_file = 4;
    fs_opts.memory_data_cache_size = 64 * kMiB;

    BackgroundVCpuEnv bg{};
    bg.bg_obj_store_env = bg_env.get();
    auto fs = std::make_unique<OssFs>(fs_opts, bg);
    ASSERT_EQ(fs->init(), 0);

    uint64_t nid = 0;
    struct stat st {};
    ASSERT_EQ(fs->lookup(kMountPointNodeId, "slow.mp4", &nid, &st), 0);

    // 2a. Handle close cancels in-flight Wave 1 prefetch well under 2s.
    {
      void *fh = nullptr;
      bool keep = false;
      ASSERT_EQ(fs->open(nid, O_RDONLY, &fh, &keep), 0);
      for (int i = 0; i < 4; ++i) {
        std::string g = read_fs_range_open(fs.get(), nid, fh,
                                           static_cast<off_t>(i * 128 * 1024),
                                           128 * 1024);
        ASSERT_EQ(g.size(), 128u * 1024u);
      }
      for (int i = 0; i < 50 && bg_started.load(std::memory_order_acquire) < 1;
           ++i) {
        photon::thread_usleep(10 * 1000);
      }
      ASSERT_GE(bg_started.load(std::memory_order_acquire), 1);

      auto t0 = std::chrono::steady_clock::now();
      ASSERT_EQ(fs->release(nid, fh), 0);
      auto rel_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
      EXPECT_GE(bg_saw_token.load(std::memory_order_acquire), 1);
      EXPECT_GE(bg_cancelled.load(std::memory_order_acquire), 1);
      EXPECT_LT(rel_ms, 800);
    }

    // 2b. Seek reset cancels stale Wave 1 prefetch immediately while handle
    //     stays open.
    {
      const int prev_started = bg_started.load(std::memory_order_acquire);
      const int prev_cancelled = bg_cancelled.load(std::memory_order_acquire);
      void *fh = nullptr;
      bool keep = false;
      ASSERT_EQ(fs->open(nid, O_RDONLY, &fh, &keep), 0);
      for (int i = 0; i < 4; ++i) {
        std::string g = read_fs_range_open(fs.get(), nid, fh,
                                           static_cast<off_t>(i * 128 * 1024),
                                           128 * 1024);
        ASSERT_EQ(g.size(), 128u * 1024u);
      }
      for (int i = 0;
           i < 50 && bg_started.load(std::memory_order_acquire) <= prev_started;
           ++i) {
        photon::thread_usleep(10 * 1000);
      }
      ASSERT_GT(bg_started.load(std::memory_order_acquire), prev_started);

      // Seek far ahead to 10 MiB -> triggers reset_prefetch() -> cancels [1M,3M).
      std::string seeked =
          read_fs_range_open(fs.get(), nid, fh, 10 * kMiB, 128 * 1024);
      ASSERT_EQ(seeked.size(), 128u * 1024u);
      for (int i = 0;
           i < 40 &&
           bg_cancelled.load(std::memory_order_acquire) <= prev_cancelled;
           ++i) {
        photon::thread_usleep(10 * 1000);
      }
      EXPECT_GT(bg_cancelled.load(std::memory_order_acquire), prev_cancelled);
      ASSERT_EQ(fs->release(nid, fh), 0);
    }

    fs.reset();
    bg_env.reset();
  }
}

TEST(CloudDriveConfigTest, StreamingUploadAndHttp2ConfigRoundtrip) {
  CloudDriveConfig cfg;
  std::string err;

  // Defaults remain backwards-compatible.
  ASSERT_EQ(parse_cloud_drive_config(
                R"({"provider":"gdrive","client_id":"cid","client_secret":"sec","refresh_token":"rt"})",
                &cfg, &err),
            0)
      << err;
  EXPECT_FALSE(cfg.streaming_upload);
  EXPECT_EQ(cfg.streaming_upload_chunk_size, 0u);
  EXPECT_EQ(cfg.http_transport, "photon");
  EXPECT_FALSE(cfg.enable_http2);

  // enable_http2=true automatically selects curl transport; streaming chunk aligns to 256 KiB.
  ASSERT_EQ(parse_cloud_drive_config(
                R"({"provider":"gdrive","client_id":"cid","client_secret":"sec","refresh_token":"rt",
                    "streaming_upload":true,"streaming_upload_chunk_size":600000,"enable_http2":true})",
                &cfg, &err),
            0)
      << err;
  EXPECT_TRUE(cfg.streaming_upload);
  EXPECT_EQ(cfg.streaming_upload_chunk_size, 512u * 1024u);
  EXPECT_EQ(cfg.http_transport, "curl");
  EXPECT_TRUE(cfg.enable_http2);

  // Roundtrip preserves options.
  CloudDriveConfig cfg2;
  ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &cfg2, &err), 0) << err;
  EXPECT_TRUE(cfg2.streaming_upload);
  EXPECT_EQ(cfg2.streaming_upload_chunk_size, 512u * 1024u);
  EXPECT_EQ(cfg2.http_transport, "curl");
  EXPECT_TRUE(cfg2.enable_http2);

  // http_transport="http2" normalizes to "curl" + enable_http2=true; OneDrive aligns to 320 KiB.
  ASSERT_EQ(parse_cloud_drive_config(
                R"({"provider":"onedrive","client_id":"cid","refresh_token":"rt",
                    "http_transport":"http2","streaming_upload":true,"streaming_upload_chunk_size":700000})",
                &cfg, &err),
            0)
      << err;
  EXPECT_EQ(cfg.http_transport, "curl");
  EXPECT_TRUE(cfg.enable_http2);
  EXPECT_EQ(cfg.streaming_upload_chunk_size, 640u * 1024u);

  // Unknown transport rejected cleanly.
  EXPECT_EQ(parse_cloud_drive_config(
                R"({"provider":"onedrive","client_id":"cid","refresh_token":"rt","http_transport":"bogus"})",
                &cfg, &err),
            -EINVAL);
}

TEST(CloudDriveTransportTest, CurlHttp2TransportConcurrencyGzipRedirectAndE2E) {
  ASSERT_TRUE(curl_http_transport_supported());
  INIT_PHOTON();
  MockCloudHttpServer server(Provider::kGoogleDrive);
  server.add_node({"id-1", "hello.txt", "root-id", false, false,
                   "hello from curl transport", "v1"});
  uint16_t port = server.start();
  ASSERT_NE(port, 0);

  // Secondary mock server on a distinct port to verify cross-origin redirect
  // never forwards Authorization: Bearer headers.
  MockCloudHttpServer other_server(Provider::kGoogleDrive);
  uint16_t other_port = other_server.start();
  ASSERT_NE(other_port, 0);

  PhotonTransportOptions topts;
  topts.verify_peer = false;
  topts.max_buffered_body = 32 * 1024;
  topts.timeout_us = 10ULL * 1000 * 1000;
  auto transport = new_curl_http_transport(topts, /*enable_http2=*/true);
  ASSERT_NE(transport, nullptr);

  // 1. Concurrent Photon coroutines on the SAME vCPU exercising GET/POST/PUT/PATCH/DELETE.
  constexpr int kConcurrent = 8;
  photon::semaphore done(0);
  std::atomic<int> ok_cnt{0};
  for (int i = 0; i < kConcurrent; i++) {
    photon::thread_create11([&, i]() {
      DEFER(done.signal(1));
      HttpRequest req;
      HttpMethod methods[] = {HttpMethod::kGet, HttpMethod::kPost,
                              HttpMethod::kPut, HttpMethod::kPatch,
                              HttpMethod::kDelete};
      req.method = methods[i % 5];
      req.url = "http://127.0.0.1:" + std::to_string(port) + "/mock_echo_auth";
      req.add_header("Authorization", "Bearer secret-tok");
      std::string payload = "body-" + std::to_string(i);
      struct iovec iov {
        payload.data(), payload.size()
      };
      IovecUploadSource src(&iov, 1);
      if (req.method == HttpMethod::kPost || req.method == HttpMethod::kPut ||
          req.method == HttpMethod::kPatch) {
        if (i % 2 == 0) {
          req.body = payload;
        } else {
          req.body_source = &src;
          req.body_offset = 0;
          req.body_size = payload.size();
        }
      }
      HttpResponse resp;
      if (transport->send(req, resp) == 0 && resp.status == 200) {
        auto doc = parse_json(resp.body);
        if (doc && json_str(doc["auth"]) == "Bearer secret-tok") {
          ok_cnt.fetch_add(1);
        }
      }
    });
  }
  done.wait(kConcurrent);
  EXPECT_EQ(ok_cnt.load(), kConcurrent);
  EXPECT_GE(transport->transport_stats().total_requests,
            static_cast<uint64_t>(kConcurrent));

  // 2. Gzip transparent decompression & decompression-bomb protection (-EFBIG).
  {
    HttpRequest req;
    req.url = "http://127.0.0.1:" + std::to_string(port) + "/mock_gzip";
    req.accept_gzip = true;
    HttpResponse resp;
    ASSERT_EQ(transport->send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
    auto doc = parse_json(resp.body);
    ASSERT_TRUE(doc);
    EXPECT_TRUE(json_bool(doc["gzip_ok"], false));
    EXPECT_EQ(json_str(doc["msg"]), "hello_curl_h2");
  }
  {
    HttpRequest req;
    req.url = "http://127.0.0.1:" + std::to_string(port) +
              "/mock_gzip?repeat=big";
    req.accept_gzip = true;
    HttpResponse resp;
    EXPECT_EQ(transport->send(req, resp), -EFBIG);
  }

  // 3. Cross-origin 302 redirect strips Authorization header; same-origin keeps it.
  {
    HttpRequest req;
    req.follow_redirects = true;
    req.url = "http://127.0.0.1:" + std::to_string(port) +
              "/mock_redirect?to=" +
              url_encode("http://127.0.0.1:" + std::to_string(other_port) +
                         "/mock_echo_auth");
    req.add_header("Authorization", "Bearer top-secret");
    HttpResponse resp;
    ASSERT_EQ(transport->send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
    auto doc = parse_json(resp.body);
    ASSERT_TRUE(doc);
    EXPECT_EQ(json_str(doc["auth"]), "");
  }
  {
    HttpRequest req;
    req.follow_redirects = true;
    req.url = "http://127.0.0.1:" + std::to_string(port) +
              "/mock_redirect?to=/mock_echo_auth";
    req.add_header("Authorization", "Bearer same-origin");
    HttpResponse resp;
    ASSERT_EQ(transport->send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
    auto doc = parse_json(resp.body);
    ASSERT_TRUE(doc);
    EXPECT_EQ(json_str(doc["auth"]), "Bearer same-origin");
  }

  // 4. Non-Photon OS thread fallback works cleanly (yield Photon vCPU so
  //    MockCloudHttpServer can serve the request from the main Photon vCPU).
  {
    int thread_r = -1;
    int thread_status = 0;
    std::atomic<bool> os_done{false};
    std::thread os_th([&]() {
      auto t2 = new_curl_http_transport(topts, true);
      HttpRequest req;
      req.url = "http://127.0.0.1:" + std::to_string(port) + "/mock_echo_auth";
      HttpResponse resp;
      thread_r = t2->send(req, resp);
      thread_status = resp.status;
      os_done.store(true, std::memory_order_release);
    });
    while (!os_done.load(std::memory_order_acquire)) {
      photon::thread_usleep(1000);
    }
    os_th.join();
    EXPECT_EQ(thread_r, 0);
    EXPECT_EQ(thread_status, 200);
  }

  // 5. Strict TLS verification fails closed when ca_file is unreadable.
  {
    PhotonTransportOptions strict_opts;
    strict_opts.verify_peer = true;
    strict_opts.ca_file = "/nonexistent/ca-bundle.pem";
    auto strict_t = new_curl_http_transport(strict_opts, true);
    HttpRequest req;
    req.url = "https://127.0.0.1:" + std::to_string(port) + "/mock_echo_auth";
    HttpResponse resp;
    EXPECT_LT(strict_t->send(req, resp), 0);
  }

  // 6. End-to-end CloudDriveStore over CurlHttpTransport (http_transport="curl").
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "sec";
    cfg.refresh_token = "rt";
    cfg.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
    cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port) + "/drive/v3";
    cfg.upload_base_url =
        "http://127.0.0.1:" + std::to_string(port) + "/upload/drive/v3";
    cfg.tls_verify = false;
    cfg.http_transport = "curl";
    cfg.enable_http2 = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    ObjStoreOptions store_opts;
    store_opts.request_timeout_us = 10ULL * 1000 * 1000;
    store_opts.cloud_drive_shared = make_cloud_drive_shared(cfg);
    std::unique_ptr<IObjStore> store(new_cloud_drive_store(store_opts));
    ASSERT_NE(store, nullptr);

    struct stat st {};
    std::string etag;
    ASSERT_EQ(store->stat("/hello.txt", &st, &etag), 0);
    EXPECT_EQ(st.st_size, 25);

    char rbuf[32] = {};
    struct iovec riov {
      rbuf, 25
    };
    ASSERT_EQ(store->get_object_range("/hello.txt", &riov, 1, 0), 25);
    EXPECT_EQ(std::string(rbuf, 25), "hello from curl transport");

    std::string wdata = "uploaded via curl multi";
    struct iovec wiov {
      wdata.data(), wdata.size()
    };
    ASSERT_EQ(store->put_object("/curl_up.txt", &wiov, 1),
              static_cast<ssize_t>(wdata.size()));
    ASSERT_EQ(store->stat("/curl_up.txt", &st, &etag), 0);
    EXPECT_EQ(static_cast<size_t>(st.st_size), wdata.size());
  }
}

TEST(CloudDriveApiTest, StreamingUploadProtocolAcrossAllThreeClouds) {
  std::string err;

  // --- 1. Google Drive: bytes start-end/* -> 308 -> bytes start-end/total -> 200 + MD5 + abort ---
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "sec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.streaming_upload = true;
    cfg.streaming_upload_chunk_size = 256 * 1024;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    std::vector<std::string> seen_ranges;
    std::string received;
    bool injected_503 = false;
    int deletes = 0;
    bool saw_upload_len_header = false;

    auto fake = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPost &&
              req.url.find("uploadType=resumable") != std::string::npos) {
            if (!header_value(req.headers, "X-Upload-Content-Length").empty()) {
              saw_upload_len_header = true;
            }
            resp.status = 200;
            resp.headers.push_back(
                {"Location", "https://upload.example/gd-stream-1"});
            return 0;
          }
          if (req.method == HttpMethod::kDelete &&
              req.url == "https://upload.example/gd-stream-1") {
            deletes++;
            resp.status = 204;
            return 0;
          }
          if (req.method == HttpMethod::kPut &&
              req.url == "https://upload.example/gd-stream-1") {
            std::string cr = header_value(req.headers, "Content-Range");
            seen_ranges.push_back(cr);
            if (cr.rfind("bytes */", 0) == 0) {
              resp.status = 308;
              if (!received.empty()) {
                resp.headers.push_back(
                    {"Range", "bytes=0-" + std::to_string(received.size() - 1)});
              }
              return 0;
            }
            if (!injected_503 && received.size() == 256 * 1024) {
              injected_503 = true;
              resp.status = 503;
              return 0;
            }
            received.append(req.body);
            if (cr.find("/*") != std::string::npos) {
              resp.status = 308;
              resp.headers.push_back(
                  {"Range", "bytes=0-" + std::to_string(received.size() - 1)});
              return 0;
            }
            StreamingMd5Hasher md5;
            md5.update(received.data(), received.size());
            std::string hex = md5.final_hex();
            resp.status = 200;
            resp.body = R"({"id":"gd-s1","name":"s.bin","mimeType":"application/octet-stream","size":")" +
                        std::to_string(received.size()) +
                        R"(","md5Checksum":")" + hex +
                        R"(","parents":["root-id"]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_google_drive_api(cfg, tokens, std::move(fake));
    static_cast<CloudApiBase *>(api.get())->set_retry_policy({4, 1000, 5000});
    EXPECT_TRUE(api->supports_streaming_upload(0));

    std::unique_ptr<StreamingUploadHandle> h;
    ASSERT_EQ(api->begin_streaming_upload("root-id", "s.bin", nullptr, 0,
                                          256 * 1024, &h),
              0);
    EXPECT_FALSE(saw_upload_len_header);
    std::string c0(256 * 1024, 'A');
    std::string c1(256 * 1024, 'B');
    std::string c2(12345, 'C');
    DriveItem out;
    ASSERT_EQ(h->write_chunk(c0.data(), c0.size(), false, &out), 0);
    ASSERT_EQ(h->write_chunk(c1.data(), c1.size(), false, &out), 0);
    ASSERT_EQ(h->write_chunk(c2.data(), c2.size(), true, &out), 0);
    EXPECT_TRUE(injected_503);
    EXPECT_EQ(received, c0 + c1 + c2);
    EXPECT_EQ(out.id, "gd-s1");
    EXPECT_EQ(out.size, received.size());
    EXPECT_EQ(seen_ranges[0], "bytes 0-262143/*");
    EXPECT_EQ(seen_ranges.back(), "bytes 524288-536632/536633");

    // Abort sends DELETE on uncommitted session.
    std::unique_ptr<StreamingUploadHandle> h2;
    ASSERT_EQ(api->begin_streaming_upload("root-id", "ab.bin", nullptr, 0,
                                          256 * 1024, &h2),
              0);
    h2->abort();
    EXPECT_EQ(deletes, 1);
  }

  // --- 2. Baidu Netdisk: precreate(size=0, 1024 dummy slots) -> superfile2 -> create(real size & block_list) ---
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "cid";
    cfg.client_secret = "sec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.streaming_upload = true;
    cfg.streaming_upload_chunk_size = 256 * 1024;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    size_t precreate_slots = 0;
    std::string precreate_size;
    std::vector<uint64_t> partseqs;
    std::string create_size;
    std::vector<std::string> created_md5s;
    std::map<uint64_t, std::string> uploaded;

    auto extract_kv = [](std::string_view src, std::string_view key,
                         char delim) -> std::string {
      size_t start = 0;
      if (delim == '&') {
        size_t q = src.find('?');
        if (q != std::string_view::npos) src = src.substr(q + 1);
      }
      while (start < src.size()) {
        size_t amp = src.find('&', start);
        if (amp == std::string_view::npos) amp = src.size();
        std::string_view pair = src.substr(start, amp - start);
        size_t eq = pair.find('=');
        if (eq != std::string_view::npos && pair.substr(0, eq) == key) {
          std::string_view v = pair.substr(eq + 1);
          std::string out;
          for (size_t i = 0; i < v.size(); i++) {
            if (v[i] == '%' && i + 2 < v.size()) {
              char hex[3] = {v[i + 1], v[i + 2], 0};
              out.push_back(static_cast<char>(strtol(hex, nullptr, 16)));
              i += 2;
            } else if (v[i] == '+') {
              out.push_back(' ');
            } else {
              out.push_back(v[i]);
            }
          }
          return out;
        }
        start = amp + 1;
      }
      return {};
    };

    auto fake = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("method=precreate") != std::string::npos) {
            precreate_size = extract_kv(req.body, "size", 'f');
            auto bl_doc = parse_json("{\"a\":" +
                                     extract_kv(req.body, "block_list", 'f') +
                                     "}");
            precreate_slots = bl_doc ? bl_doc["a"].num_children() : 0;
            resp.status = 200;
            resp.body =
                R"({"errno":0,"return_type":1,"uploadid":"bd-stream-uid"})";
            return 0;
          }
          if (req.url.find("method=locateupload") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"servers":[{"server":"https://d.pcs.baidu.com"}]})";
            return 0;
          }
          if (req.url.find("/pcs/superfile2") != std::string::npos) {
            uint64_t seq = std::stoull(extract_kv(req.url, "partseq", '&'));
            partseqs.push_back(seq);
            size_t h_end = req.body.find("\r\n\r\n");
            size_t tail = req.body.rfind("\r\n--");
            std::string slice = req.body.substr(h_end + 4, tail - (h_end + 4));
            uploaded[seq] = slice;
            StreamingMd5Hasher md5;
            md5.update(slice.data(), slice.size());
            resp.status = 200;
            resp.body = "{\"md5\":\"" + md5.final_hex() + "\"}";
            return 0;
          }
          if (req.url.find("method=create") != std::string::npos) {
            create_size = extract_kv(req.body, "size", 'f');
            auto bl_doc = parse_json("{\"a\":" +
                                     extract_kv(req.body, "block_list", 'f') +
                                     "}");
            if (bl_doc && bl_doc["a"]) {
              for (size_t i = 0; i < bl_doc["a"].num_children(); i++) {
                created_md5s.push_back(json_str(bl_doc["a"][i]));
              }
            }
            resp.status = 200;
            resp.body = R"({"errno":0,"fs_id":99001,"path":"/apps/bd_stream.bin","size":)" +
                        create_size + R"(,"mtime":1700000000})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_baidu_drive_api(cfg, tokens, std::move(fake));
    EXPECT_TRUE(api->supports_streaming_upload(0));

    std::unique_ptr<StreamingUploadHandle> h;
    ASSERT_EQ(api->begin_streaming_upload("/apps", "bd_stream.bin", nullptr, 0,
                                          256 * 1024, &h),
              0);
    EXPECT_EQ(precreate_size, "0");
    EXPECT_EQ(precreate_slots, 256u);

    std::string p0(256 * 1024, 'X');
    std::string p1(256 * 1024, 'Y');
    std::string p2(7777, 'Z');
    DriveItem out;
    ASSERT_EQ(h->write_chunk(p0.data(), p0.size(), false, &out), 0);
    ASSERT_EQ(h->write_chunk(p1.data(), p1.size(), false, &out), 0);
    ASSERT_EQ(h->write_chunk(p2.data(), p2.size(), true, &out), 0);
    EXPECT_EQ(partseqs, (std::vector<uint64_t>{0, 1, 2}));
    EXPECT_EQ(create_size, std::to_string(p0.size() + p1.size() + p2.size()));
    EXPECT_EQ(created_md5s.size(), 3u);
    EXPECT_EQ(uploaded[0] + uploaded[1] + uploaded[2], p0 + p1 + p2);
    EXPECT_EQ(out.fs_id, 99001u);
    EXPECT_EQ(out.size, p0.size() + p1.size() + p2.size());
  }

  // --- 3. OneDrive: rejects unknown size (-EOPNOTSUPP), streams known size + zero-tail + QuickXorHash ---
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.drive_id = "drv-1";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.streaming_upload = true;
    cfg.streaming_upload_chunk_size = 320 * 1024;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    std::string received;
    int deletes = 0;
    auto fake = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPost &&
              req.url.find("/createUploadSession") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"uploadUrl":"https://up.onedrive.example/s1"})";
            return 0;
          }
          if (req.method == HttpMethod::kDelete &&
              req.url == "https://up.onedrive.example/s1") {
            deletes++;
            resp.status = 204;
            return 0;
          }
          if (req.method == HttpMethod::kPut &&
              req.url == "https://up.onedrive.example/s1") {
            std::string cr = header_value(req.headers, "Content-Range");
            received.append(req.body);
            size_t slash = cr.rfind('/');
            uint64_t total = std::stoull(cr.substr(slash + 1));
            if (received.size() < total) {
              resp.status = 202;
              resp.body = "{\"nextExpectedRanges\":[\"" +
                          std::to_string(received.size()) + "-\"]}";
              return 0;
            }
            QuickXorHasher qxh;
            qxh.update(received.data(), received.size());
            resp.status = 201;
            resp.body = R"({"id":"od-s1","name":"prealloc.bin","size":)" +
                        std::to_string(received.size()) +
                        R"(,"cTag":"ct-s1","file":{"hashes":{"quickXorHash":")" +
                        qxh.final_base64() + R"("}}})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_onedrive_api(cfg, tokens, std::move(fake));
    EXPECT_FALSE(api->supports_streaming_upload(0));
    EXPECT_TRUE(api->supports_streaming_upload(700 * 1024));

    std::unique_ptr<StreamingUploadHandle> h;
    EXPECT_EQ(api->begin_streaming_upload("root-id", "x.bin", nullptr, 0,
                                          320 * 1024, &h),
              -EOPNOTSUPP);

    constexpr uint64_t kTotal = 700 * 1024;
    ASSERT_EQ(api->begin_streaming_upload("root-id", "prealloc.bin", nullptr,
                                          kTotal, 320 * 1024, &h),
              0);
    std::string p0(320 * 1024, 'M');
    std::string p1(100 * 1024, 'N');
    DriveItem out;
    ASSERT_EQ(h->write_chunk(p0.data(), p0.size(), false, &out), 0);
    // Finalize early: remaining 280 KiB must be zero-filled up to kTotal.
    ASSERT_EQ(h->write_chunk(p1.data(), p1.size(), true, &out), 0);
    EXPECT_EQ(received.size(), kTotal);
    EXPECT_EQ(received.substr(0, p0.size()), p0);
    EXPECT_EQ(received.substr(p0.size(), p1.size()), p1);
    EXPECT_EQ(received.substr(p0.size() + p1.size()),
              std::string(kTotal - p0.size() - p1.size(), '\0'));
    EXPECT_EQ(out.id, "od-s1");

    // Abort sends DELETE on uncommitted uploadUrl.
    std::unique_ptr<StreamingUploadHandle> h2;
    ASSERT_EQ(api->begin_streaming_upload("root-id", "ab.bin", nullptr,
                                          kTotal, 320 * 1024, &h2),
              0);
    h2->abort();
    EXPECT_EQ(deletes, 1);
  }
}

TEST(CloudDriveMockServerTest,
     SequentialStreamingUploadZeroTempDiskAndFallbacks) {
  INIT_PHOTON();
  auto run_fs_case = [](Provider provider, uint64_t stream_chunk_sz,
                        bool pre_truncate, bool do_random_seek_before_chunk,
                        bool do_random_seek_after_chunk) {
    TempDirGuard staging("cd_stream_e2e");
    MockCloudHttpServer server(provider);
    uint16_t port = server.start();
    ASSERT_NE(port, 0);

    CloudDriveConfig cfg;
    cfg.provider = provider;
    cfg.client_id = "test-cid";
    cfg.client_secret = "test-sec";
    cfg.refresh_token = "test-rt";
    cfg.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
    if (provider == Provider::kGoogleDrive) {
      cfg.api_base_url =
          "http://127.0.0.1:" + std::to_string(port) + "/drive/v3";
      cfg.upload_base_url =
          "http://127.0.0.1:" + std::to_string(port) + "/upload/drive/v3";
    } else if (provider == Provider::kBaidu) {
      cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port);
      cfg.upload_base_url = "http://127.0.0.1:" + std::to_string(port);
      cfg.root_folder_id = "/apps";
      server.add_node({"/apps", "apps", "/", true, false, "", "",
                       "2026-01-01T00:00:00Z", 10});
    } else {
      cfg.drive_id = "od-drive";
      cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port) + "/v1.0";
    }
    cfg.tls_verify = false;
    cfg.streaming_upload = true;
    cfg.streaming_upload_chunk_size = stream_chunk_sz;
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

    // Build a deterministic ~1.7 MiB payload spanning multiple chunks.
    const size_t kTotal = stream_chunk_sz * 3 + 123456;
    std::string payload(kTotal, '\0');
    for (size_t i = 0; i < kTotal; i++) {
      payload[i] = static_cast<char>((i * 31 + 17) & 0xFF);
    }

    uint64_t nid = 0;
    void *fh = nullptr;
    struct stat st {};
    ASSERT_EQ(fs->creat(kMountPointNodeId, "stream_big.bin",
                        O_CREAT | O_RDWR | O_TRUNC, 0644, 0, 0, 0, &nid, &st,
                        &fh),
              0);

    if (pre_truncate) {
      struct stat tstat {};
      tstat.st_size = static_cast<off_t>(kTotal);
      ASSERT_EQ(fs->setattr(nid, &tstat, FUSE_SET_ATTR_SIZE), 0);
    }

    if (do_random_seek_before_chunk) {
      // Write 128 KiB sequentially, then overwrite offset 0..4096 -> must fall back
      // cleanly to staging without error!
      ASSERT_EQ(fs->write(nid, fh, payload.data(), 128 * 1024, 0),
                128 * 1024);
      std::string patch(4096, 'P');
      ASSERT_EQ(fs->write(nid, fh, patch.data(), patch.size(), 0), 4096);
      ASSERT_EQ(fs->fsync(nid, fh, false), 0);
      ASSERT_EQ(fs->release(nid, fh), 0);

      std::string expected = payload.substr(0, 128 * 1024);
      memcpy(expected.data(), patch.data(), patch.size());
      void *rfh = nullptr;
      bool keep = false;
      ASSERT_EQ(fs->open(nid, O_RDONLY, &rfh, &keep), 0);
      std::string got = read_fs_range_open(fs.get(), nid, rfh, 0,
                                           expected.size());
      ASSERT_EQ(fs->release(nid, rfh), 0);
      EXPECT_EQ(got, expected);
      fs.reset();
      bg_env.reset();
      return;
    }

    if (do_random_seek_after_chunk) {
      // Write > 1 chunk so remote session has started, then seek backward -> -ESPIPE
      // and release() must abort the remote session cleanly!
      size_t first_part = stream_chunk_sz + 65536;
      for (size_t off = 0; off < first_part; off += 65536) {
        size_t step = std::min<size_t>(65536, first_part - off);
        ASSERT_EQ(fs->write(nid, fh, payload.data() + off, step,
                            static_cast<off_t>(off)),
                  static_cast<ssize_t>(step));
      }
      EXPECT_EQ(server.session_creates(), 1);
      EXPECT_EQ(fs->write(nid, fh, "XXXX", 4, 0), -ESPIPE);
      // Release aborts uncommitted remote session cleanly.
      fs->release(nid, fh);
      EXPECT_GE(server.session_cancels(), 1);
      fs.reset();
      bg_env.reset();
      return;
    }

    auto get_fh_staging_bytes = [](void *handle) -> int64_t {
      auto *fi = static_cast<FileInode *>(
          static_cast<IFileHandleFuseLL *>(handle)->get_inode());
      if (!fi || !fi->rw_ctx) return 0;
      struct stat fst {};
      int64_t real_bytes = 0;
      if (fi->rw_ctx->staging_fd >= 0 &&
          ::fstat(fi->rw_ctx->staging_fd, &fst) == 0) {
        real_bytes = std::max<int64_t>(fst.st_size, fst.st_blocks * 512);
      }
      return std::max<int64_t>(fi->rw_ctx->staging_disk_bytes, real_bytes);
    };

    // Pure sequential writes in 128 KiB FUSE chunks.
    int64_t peak_staging_bytes = 0;
    for (size_t off = 0; off < kTotal; off += 128 * 1024) {
      size_t step = std::min<size_t>(128 * 1024, kTotal - off);
      ASSERT_EQ(fs->write(nid, fh, payload.data() + off, step,
                          static_cast<off_t>(off)),
                static_cast<ssize_t>(step));
      peak_staging_bytes =
          std::max<int64_t>(peak_staging_bytes, get_fh_staging_bytes(fh));
    }
    ASSERT_EQ(fs->fsync(nid, fh, false), 0);
    peak_staging_bytes =
        std::max<int64_t>(peak_staging_bytes, get_fh_staging_bytes(fh));
    ASSERT_EQ(fs->release(nid, fh), 0);

    bool expect_zero_disk =
        (provider == Provider::kGoogleDrive || provider == Provider::kBaidu ||
         pre_truncate);
    if (expect_zero_disk) {
      EXPECT_EQ(peak_staging_bytes, 0)
          << "streaming upload must not write staging blocks to temp_dir";
      EXPECT_EQ(server.session_creates(), 1);
      EXPECT_GE(server.chunk_put_offsets().size(), 4u);
    } else {
      // OneDrive without pre-truncation seamlessly fell back to staging.
      EXPECT_GT(peak_staging_bytes, 0);
    }

    // Verify full readback matches byte-for-byte.
    void *rfh = nullptr;
    bool keep = false;
    ASSERT_EQ(fs->open(nid, O_RDONLY, &rfh, &keep), 0);
    std::string readback;
    readback.reserve(kTotal);
    for (size_t off = 0; off < kTotal; off += 256 * 1024) {
      size_t step = std::min<size_t>(256 * 1024, kTotal - off);
      readback.append(read_fs_range_open(fs.get(), nid, rfh,
                                         static_cast<off_t>(off), step));
    }
    ASSERT_EQ(fs->release(nid, rfh), 0);
    EXPECT_EQ(readback, payload);

    // Also verify small file (< chunk_size) skips resumable session AND uses 0 disk!
    if (provider == Provider::kGoogleDrive) {
      server.clear_upload_stats();
      uint64_t snid = 0;
      void *sfh = nullptr;
      std::string small_data(100 * 1024, 'S');
      ASSERT_EQ(fs->creat(kMountPointNodeId, "small_mem.bin",
                          O_CREAT | O_RDWR | O_TRUNC, 0644, 0, 0, 0, &snid, &st,
                          &sfh),
                0);
      ASSERT_EQ(fs->write(snid, sfh, small_data.data(), small_data.size(), 0),
                static_cast<ssize_t>(small_data.size()));
      EXPECT_EQ(get_fh_staging_bytes(sfh), 0);
      ASSERT_EQ(fs->fsync(snid, sfh, false), 0);
      EXPECT_EQ(get_fh_staging_bytes(sfh), 0);
      ASSERT_EQ(fs->release(snid, sfh), 0);
      EXPECT_EQ(server.session_creates(), 0);
    }

    fs.reset();
    bg_env.reset();
  };

  // 1. Google Drive: zero-disk unknown-length streaming + small-file 0-disk 1-RTT.
  run_fs_case(Provider::kGoogleDrive, 512 * 1024, false, false, false);
  // 2. Google Drive: random seek before chunk 1 falls back seamlessly.
  run_fs_case(Provider::kGoogleDrive, 512 * 1024, false, true, false);
  // 3. Google Drive: random seek after chunk 1 returns -ESPIPE and aborts session.
  run_fs_case(Provider::kGoogleDrive, 512 * 1024, false, false, true);
  // 4. Baidu Netdisk: zero-disk unknown-length streaming via precreate+superfile2+create.
  run_fs_case(Provider::kBaidu, 512 * 1024, false, false, false);
  // 5. OneDrive without pre-truncation: seamless fallback to random-write staging.
  run_fs_case(Provider::kOneDrive, 640 * 1024, false, false, false);
  // 6. OneDrive with ftruncate pre-allocation: zero-disk streaming via upload session!
  run_fs_case(Provider::kOneDrive, 640 * 1024, true, false, false);
}

// ============================================================================
// Observability (MetricsCollector), OneDrive/SharePoint Discovery & Guards,
// and Google Docs >10 MiB exportLinks Fallback
// ============================================================================

TEST(CloudDriveObservabilityTest,
     MetricsCollectorIntegrationApiCachesAndJournal) {
  Metric::set_enabled_metrics("all");
  DEFER(Metric::set_enabled_metrics(""));

  TempDirGuard dir("cd_metrics_obs");
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.drive_id = "drv-obs";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.read_cache = true;
  cfg.read_cache_dir = dir.path() + "/rc";
  cfg.read_cache_block_size = 64 * 1024;
  cfg.journal_dir = dir.path() + "/journal";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg, "", dir.path());
  ASSERT_NE(shared->read_cache, nullptr);
  ASSERT_NE(shared->journal, nullptr);
  shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});

  // 1. Trigger API 429 rate-limit + 423 Locked retries -> 200 OK via FakeTransport.
  int stat_attempts = 0;
  const std::string file_body(16384, 'M');
  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.url.find(":/obs.bin:") != std::string::npos &&
            req.method == HttpMethod::kGet) {
          stat_attempts++;
          if (stat_attempts == 1) {
            resp.status = 429;
            resp.headers.push_back({"Retry-After", "0"});
            resp.body = R"({"error":{"code":"activityLimitReached"}})";
            return 0;
          }
          if (stat_attempts == 2) {
            resp.status = 423;
            resp.body = R"({"error":{"code":"resourceLocked"}})";
            return 0;
          }
          resp.status = 200;
          resp.body =
              R"({"id":"od-obs","name":"obs.bin","size":16384,"cTag":"c:obs1","eTag":"\"et:obs1\"","file":{},"parentReference":{"id":"root-id"},"@microsoft.graph.downloadUrl":"https://cdn.example/obs1"})";
          return 0;
        }
        if (req.url == "https://cdn.example/obs1") {
          resp.status = 200;
          resp.body = file_body;
          return 0;
        }
        if (req.method == HttpMethod::kDelete &&
            req.url.find("/items/od-obs") != std::string::npos) {
          resp.status = 204;
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                              shared->download_urls);
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

  // First stat -> ID cache miss + API 429 + 423 + 200.
  struct stat st {};
  ASSERT_EQ(store.stat("/obs.bin", &st, nullptr), 0);
  EXPECT_EQ(st.st_size, static_cast<off_t>(file_body.size()));
  EXPECT_EQ(stat_attempts, 3);

  // Second stat -> ID cache hit; negative lookup -> ID cache negative hit.
  ASSERT_EQ(store.stat("/obs.bin", &st, nullptr), 0);
  shared->id_cache->put_negative("/nope.bin");
  EXPECT_EQ(shared->id_cache->lookup("/nope.bin", nullptr),
            IdPathCache::LookupStatus::kNegative);

  // First read -> SparseReadCache miss (fills cache); second read -> cache hit.
  std::string buf(file_body.size(), '\0');
  struct iovec iov {
    buf.data(), buf.size()
  };
  ASSERT_EQ(store.get_object_range("/obs.bin", &iov, 1, 0, nullptr),
            static_cast<ssize_t>(file_body.size()));
  EXPECT_EQ(buf, file_body);
  ASSERT_EQ(store.get_object_range("/obs.bin", &iov, 1, 0, nullptr),
            static_cast<ssize_t>(file_body.size()));
  EXPECT_GE(shared->read_cache->hits(), 1u);
  EXPECT_GE(shared->read_cache->misses(), 1u);

  // Delete triggers cd_delete metric.
  ASSERT_EQ(store.delete_object("/obs.bin"), 0);

  // Exercise UploadJournal lifecycle metrics + backlog snapshot.
  std::string jdata = "journal-metrics-payload";
  struct iovec jiov {
    jdata.data(), jdata.size()
  };
  IovecUploadSource jsrc(&jiov, 1);
  UploadJournalEntry je1, je2;
  ASSERT_EQ(shared->journal->begin_upload("/j1.txt", "id-1", "root-id",
                                          "j1.txt", "v1", &jsrc, &je1),
            0);
  shared->journal->mark_retry_pending(je1.entry_id, -EAGAIN, 60);
  ASSERT_EQ(shared->journal->begin_upload("/j2.txt", "id-2", "root-id",
                                          "j2.txt", "v1", &jsrc, &je2),
            0);
  shared->journal->mark_conflict(je2.entry_id, "v2", -ESTALE);
  auto jst = shared->journal->stats();
  EXPECT_EQ(jst.pending_count, 1u);
  EXPECT_EQ(jst.pending_bytes, jdata.size());
  EXPECT_EQ(jst.conflict_count, 1u);
  store.flush_background_work(false);

  // Wait > 500ms for MetricsCollector's 500ms aggregation timer to snapshot.
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));

  auto m = Metric::get_metrics_map(10);
  EXPECT_GE(m["cd_api_request_cnt"], 3u);
  EXPECT_GE(m["cd_onedrive_api_cnt"], 3u);
  EXPECT_GE(m["cd_api_rate_limit_cnt"], 1u);
  EXPECT_GE(m["cd_api_locked_retry_cnt"], 1u);
  EXPECT_GE(m["cd_api_retry_cnt"], 2u);
  EXPECT_GE(m["cd_stat_cnt"], 2u);
  EXPECT_GE(m["cd_delete_cnt"], 1u);
  EXPECT_GE(m["oss_read_bytes"], file_body.size() * 2);
  EXPECT_GE(m["cd_id_cache_hit_cnt"], 1u);
  EXPECT_GE(m["cd_id_cache_neg_hit_cnt"], 1u);
  EXPECT_GE(m["cd_id_cache_miss_cnt"], 1u);
  EXPECT_GE(m["cd_read_cache_hit_cnt"], 1u);
  EXPECT_GE(m["cd_read_cache_hit_bytes"], file_body.size());
  EXPECT_GE(m["cd_read_cache_miss_cnt"], 1u);
  EXPECT_GE(m["cd_journal_enqueue_cnt"], 2u);
  EXPECT_GE(m["cd_journal_retry_cnt"], 1u);
  EXPECT_GE(m["cd_journal_conflict_cnt"], 1u);
  EXPECT_GE(m["cd_journal_pending_cnt"], 1u);
  EXPECT_GE(m["cd_journal_pending_bytes"], jdata.size());
  EXPECT_GE(m["cd_journal_conflicts_cnt"], 1u);

  std::string mstr = Metric::get_metrics_string(10);
  EXPECT_NE(mstr.find("cd_api_request"), std::string::npos);
  EXPECT_NE(mstr.find("cd_onedrive_api"), std::string::npos);
  EXPECT_NE(mstr.find("oss_read"), std::string::npos);
}

TEST(CloudDriveAuthorizeTest, OneDriveBusinessAndSharePointDiscovery) {
  const std::string base = "https://graph.microsoft.com/v1.0";

  // 1. Business + SharePoint multi-page discovery, deduplication, and formatting.
  {
    FakeHttpTransport transport(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          EXPECT_EQ(header_value(req.headers, "Authorization"),
                    "Bearer tok-biz");
          if (req.url == base + "/me/drives?$select=id,name,driveType,webUrl,owner") {
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"b!drv-personal","name":"OneDrive","driveType":"business","webUrl":"https://contoso-my.sharepoint.com/personal/alice","owner":{"user":{"displayName":"Alice"}}}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/me/drives?page=2"})";
            return 0;
          }
          if (req.url == base + "/me/drives?page=2") {
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"b!drv-shared","name":"Documents","driveType":"documentLibrary","webUrl":"https://contoso.sharepoint.com/sites/eng/Shared%20Documents"}]})";
            return 0;
          }
          if (req.url.find("/sites?search=") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"contoso.sharepoint.com,guid1,guid2","name":"eng","displayName":"Engineering","webUrl":"https://contoso.sharepoint.com/sites/eng"}]})";
            return 0;
          }
          if (req.url.find("/sites/contoso.sharepoint.com%2Cguid1%2Cguid2/drives") !=
              std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"b!drv-shared","name":"Documents","driveType":"documentLibrary","webUrl":"https://contoso.sharepoint.com/sites/eng/Shared%20Documents"},{"id":"b!drv-wiki","name":"DesignDocs","driveType":"documentLibrary","webUrl":"https://contoso.sharepoint.com/sites/eng/DesignDocs"}]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    std::vector<DiscoveredOneDrive> drives;
    std::string warn;
    ASSERT_EQ(discover_all_onedrive_targets(&transport, base, "tok-biz", true,
                                            "*", &drives, &warn),
              0);
    EXPECT_TRUE(warn.empty()) << warn;
    ASSERT_EQ(drives.size(), 3u);
    EXPECT_EQ(drives[0].drive_id, "b!drv-personal");
    EXPECT_EQ(drives[0].owner_name, "Alice");
    // Deduplicated b!drv-shared enriched with SharePoint site metadata!
    EXPECT_EQ(drives[1].drive_id, "b!drv-shared");
    EXPECT_EQ(drives[1].site_id, "contoso.sharepoint.com,guid1,guid2");
    EXPECT_EQ(drives[1].site_name, "Engineering");
    EXPECT_EQ(drives[2].drive_id, "b!drv-wiki");
    EXPECT_EQ(drives[2].site_id, "contoso.sharepoint.com,guid1,guid2");

    std::string formatted = format_discovered_onedrives(drives);
    EXPECT_NE(formatted.find("[1] OneDrive (business, owner=\"Alice\")"),
              std::string::npos);
    EXPECT_NE(formatted.find("site=\"Engineering\""), std::string::npos);
    EXPECT_NE(formatted.find("site_id=contoso.sharepoint.com,guid1,guid2"),
              std::string::npos);

    // Config builder propagates site_id, region, and tenant_id.
    ResolvedAuthorizeParams params;
    params.provider = Provider::kOneDrive;
    params.client_id = "cid";
    params.region = "cn";
    params.tenant = "tenant-cn";
    params.token_url =
        "https://login.chinacloudapi.cn/tenant-cn/oauth2/v2.0/token";
    params.api_base_url = "https://microsoftgraph.chinacloudapi.cn/v1.0";
    AuthorizeOptions aopts;
    OAuthTokenResult tok;
    tok.access_token = "at";
    tok.refresh_token = "rt";
    tok.expires_at = time(nullptr) + 3600;
    tok.drive_id = drives[2].drive_id;
    tok.site_id = drives[2].site_id;
    CloudDriveConfig built = build_ossfs_config_from_token(params, aopts, tok);
    EXPECT_EQ(built.drive_id, "b!drv-wiki");
    EXPECT_EQ(built.site_id, "contoso.sharepoint.com,guid1,guid2");
    EXPECT_EQ(built.region, "cn");
    EXPECT_EQ(built.tenant_id, "tenant-cn");
  }

  // 2. Personal MSA account: /me/drives fails -> /me/drive fallback, /sites 403
  //    handled gracefully as non-fatal warning.
  {
    FakeHttpTransport transport(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/me/drives") != std::string::npos) {
            resp.status = 400;
            return 0;
          }
          if (req.url.find("/me/drive") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"msa-drv-1","name":"OneDrive","driveType":"personal","webUrl":"https://onedrive.live.com"})";
            return 0;
          }
          if (req.url.find("/sites?search=") != std::string::npos) {
            resp.status = 403;
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    std::vector<DiscoveredOneDrive> drives;
    std::string warn;
    ASSERT_EQ(discover_all_onedrive_targets(&transport, base, "tok-msa", true,
                                            "*", &drives, &warn),
              0);
    ASSERT_EQ(drives.size(), 1u);
    EXPECT_EQ(drives[0].drive_id, "msa-drv-1");
    EXPECT_EQ(drives[0].drive_type, "personal");
    EXPECT_NE(warn.find("SharePoint site discovery skipped"),
              std::string::npos);
  }

  // 3. Off-origin @odata.nextLink is rejected to protect Bearer tokens.
  {
    FakeHttpTransport transport(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/sites?search=") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"s1","name":"s1"}],"@odata.nextLink":"https://evil.example/steal"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    std::vector<DiscoveredSharePointSite> sites;
    std::string err;
    EXPECT_EQ(discover_sharepoint_sites(&transport, base, "tok-sec", "*",
                                        &sites, &err),
              -EPROTO);
    EXPECT_NE(err.find("off-origin"), std::string::npos);
  }
}

TEST(CloudDriveApiTest, SharePointBypassSharedLockAnd400CharPathGuard) {
  // 1. Config JSON roundtrip for bypass_shared_lock & path limit options.
  {
    const char *raw = R"({
      "provider": "onedrive",
      "client_id": "cid",
      "refresh_token": "rt",
      "drive_id": "drv-sp",
      "site_id": "contoso.sharepoint.com,1,2",
      "bypass_shared_lock": true,
      "sharepoint_max_path_len": 350,
      "strict_sharepoint_path_check": true
    })";
    CloudDriveConfig cfg;
    std::string err;
    ASSERT_EQ(parse_cloud_drive_config(raw, &cfg, &err), 0) << err;
    EXPECT_TRUE(cfg.bypass_shared_lock);
    EXPECT_EQ(cfg.sharepoint_max_path_len, 350u);
    EXPECT_TRUE(cfg.strict_sharepoint_path_check);

    CloudDriveConfig reloaded;
    ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &reloaded, &err), 0)
        << err;
    EXPECT_TRUE(reloaded.bypass_shared_lock);
    EXPECT_EQ(reloaded.sharepoint_max_path_len, 350u);
    EXPECT_TRUE(reloaded.strict_sharepoint_path_check);
  }

  // 2. UTF-16 code unit counting (ASCII=1, CJK=1, 4-byte emoji=2).
  EXPECT_EQ(utf16_code_unit_length("abc"), 3u);
  EXPECT_EQ(utf16_code_unit_length("中文a"), 3u);
  EXPECT_EQ(utf16_code_unit_length("\xF0\x9F\x98\x80"), 2u);  // 😀 surrogate pair
  EXPECT_EQ(onedrive_effective_path_len("/dir/file.txt", false), 12u);
  EXPECT_EQ(onedrive_effective_path_len("/a:b/file.txt", true), 12u);

  // 3. Prefer: bypass-shared-lock attached to mutations & $batch, omitted on
  //    pre-authenticated uploadUrl chunk PUTs and downloads.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.drive_id = "drv-sp";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.bypass_shared_lock = true;
    cfg.upload_chunk_size = 1280 * 1024;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    int put_prefer = 0;
    int session_create_prefer = 0;
    int chunk_put_prefer = 0;
    int patch_prefer = 0;
    int delete_prefer = 0;
    int batch_prefer = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          std::string pref = header_value(req.headers, "Prefer");
          if (req.method == HttpMethod::kPut &&
              req.url.find("/content") != std::string::npos) {
            if (pref == "bypass-shared-lock") put_prefer++;
            resp.status = 200;
            resp.body =
                R"({"id":"sp-1","name":"a.txt","size":5,"cTag":"c1","file":{},"parentReference":{"id":"root-id"}})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/createUploadSession") != std::string::npos) {
            if (pref == "bypass-shared-lock") session_create_prefer++;
            resp.status = 200;
            resp.body = R"({"uploadUrl":"https://upload.example/sess1"})";
            return 0;
          }
          if (req.method == HttpMethod::kPut &&
              req.url == "https://upload.example/sess1") {
            if (!pref.empty()) chunk_put_prefer++;
            resp.status = 201;
            resp.body =
                R"({"id":"sp-2","name":"big.bin","size":655360,"cTag":"c2","file":{},"parentReference":{"id":"root-id"}})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch) {
            if (pref == "bypass-shared-lock") patch_prefer++;
            resp.status = 200;
            resp.body =
                R"({"id":"sp-1","name":"b.txt","size":5,"cTag":"c1","file":{},"parentReference":{"id":"root-id"}})";
            return 0;
          }
          if (req.method == HttpMethod::kDelete) {
            if (pref == "bypass-shared-lock") delete_prefer++;
            resp.status = 204;
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/$batch") != std::string::npos) {
            if (req.body.find("\"Prefer\":\"bypass-shared-lock\"") !=
                std::string::npos) {
              batch_prefer++;
            }
            resp.status = 200;
            resp.body =
                R"({"responses":[{"id":"0","status":204},{"id":"1","status":204}]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_onedrive_api(cfg, tokens, std::move(transport));

    std::string small_data = "hello";
    struct iovec iov {
      small_data.data(), small_data.size()
    };
    IovecUploadSource src(&iov, 1);
    DriveItem out;
    ASSERT_EQ(api->upload_new("root-id", "a.txt", &src, &out), 0);
    EXPECT_EQ(put_prefer, 1);

    std::unique_ptr<StreamingUploadHandle> sh;
    ASSERT_EQ(api->begin_streaming_upload("root-id", "big.bin", nullptr,
                                          640 * 1024, 640 * 1024, &sh),
              0);
    std::string big_data(640 * 1024, 'B');
    DriveItem sout;
    ASSERT_EQ(sh->write_chunk(big_data.data(), big_data.size(), true, &sout),
              0);
    EXPECT_EQ(session_create_prefer, 1);
    EXPECT_EQ(chunk_put_prefer, 0);

    DriveItem moved;
    ASSERT_EQ(api->move(out, "root-id", "b.txt", &moved), 0);
    struct timespec mt {
      1767225600, 0
    };
    ASSERT_EQ(api->set_mtime(moved, mt, &moved), 0);
    EXPECT_EQ(patch_prefer, 2);

    ASSERT_EQ(api->remove(moved), 0);
    EXPECT_EQ(delete_prefer, 1);

    std::vector<DriveItem> batch_items = {out, sout};
    ASSERT_EQ(api->remove_batch(batch_items), 0);
    EXPECT_EQ(batch_prefer, 1);
  }

  // 4. SharePoint 400-char path guard rejects upfront with -ENAMETOOLONG (0 RPCs)
  //    when site_id or strict_sharepoint_path_check is set, and maps HTTP 400
  //    pathTooLong -> -ENAMETOOLONG when non-strict.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.drive_id = "drv-sp";
    cfg.site_id = "contoso.sharepoint.com,1,2";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.sharepoint_max_path_len = 400;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});

    int rpc_count = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &,
            HttpResponse &resp) -> int {
          rpc_count++;
          resp.status = 400;
          resp.body = R"({"error":{"code":"pathTooLong","message":"Path exceeds 400 characters"}})";
          return 0;
        });
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    // Build a 410-char path across valid <255-byte segments: /<150>/<150>/<108>
    std::string seg1(150, 'a');
    std::string seg2(150, 'b');
    std::string seg3(108, 'c');
    std::string too_long_path = "/" + seg1 + "/" + seg2 + "/" + seg3;
    ASSERT_GT(onedrive_effective_path_len(too_long_path, false), 400u);

    std::string payload = "x";
    struct iovec iov {
      payload.data(), payload.size()
    };
    EXPECT_EQ(store.put_object(too_long_path, &iov, 1, nullptr, 0644, nullptr),
              -ENAMETOOLONG);
    EXPECT_EQ(store.put_object(too_long_path + "/", nullptr, 0, nullptr, 0755,
                               nullptr),
              -ENAMETOOLONG);
    EXPECT_EQ(store.rename_object("/short.txt", too_long_path, false, false),
              -ENAMETOOLONG);
    EXPECT_EQ(store.copy_object("/short.txt", too_long_path, false, false),
              -ENAMETOOLONG);
    EXPECT_EQ(rpc_count, 0);

    // Non-strict personal OneDrive warns and forwards; server 400 pathTooLong
    // still maps cleanly to -ENAMETOOLONG.
    shared->config.site_id.clear();
    shared->config.strict_sharepoint_path_check = false;
    shared->id_cache->put("/" + seg1, {"d1", seg1, "root-id", true, 0, {}, ""});
    shared->id_cache->put("/" + seg1 + "/" + seg2,
                          {"d2", seg2, "d1", true, 0, {}, ""});
    shared->id_cache->mark_dir_complete("/" + seg1 + "/" + seg2);
    EXPECT_EQ(store.put_object(too_long_path, &iov, 1, nullptr, 0644, nullptr),
              -ENAMETOOLONG);
    EXPECT_GT(rpc_count, 0);
  }
}

TEST(CloudDriveApiTest, GoogleDocsLargeExportLinksFallback) {
  const std::string kDocxMime =
      "application/vnd.openxmlformats-officedocument."
      "wordprocessingml.document";

  auto make_cfg = []() {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.export_google_docs = true;
    std::string err;
    EXPECT_EQ(cfg.finalize(&err), 0) << err;
    return cfg;
  };

  // 1. /export returns 403 exportSizeLimitExceeded -> falls back to
  //    ?fields=exportLinks -> follows 302 redirect (stripping Authorization
  //    when redirecting to googleusercontent.com) and downloads >10 MiB payload!
  {
    CloudDriveConfig cfg = make_cfg();
    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");

    const size_t kLargeSize = 11ULL * 1024 * 1024;
    std::string large_doc(kLargeSize, '\0');
    for (size_t i = 0; i < kLargeSize; i += 4096) {
      large_doc[i] = static_cast<char>('A' + (i / 4096) % 26);
    }

    int export_calls = 0;
    int meta_links_calls = 0;
    int docs_link_calls = 0;
    int cdn_calls = 0;
    bool docs_saw_auth = false;
    bool cdn_saw_auth = false;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/files/big-doc/export?") != std::string::npos) {
            export_calls++;
            resp.status = 403;
            resp.body =
                R"({"error":{"code":403,"message":"This file is too large to be exported.","errors":[{"reason":"exportSizeLimitExceeded"}]}})";
            return 0;
          }
          if (req.url.find("/files/big-doc?fields=exportLinks") !=
              std::string::npos) {
            meta_links_calls++;
            resp.status = 200;
            resp.body =
                "{\"exportLinks\":{\"" + kDocxMime +
                "\":\"https://docs.google.com/feeds/download/documents/export/"
                "Export?id=big-doc&exportFormat=docx\"}}";
            return 0;
          }
          if (req.url ==
              "https://docs.google.com/feeds/download/documents/export/"
              "Export?id=big-doc&exportFormat=docx") {
            docs_link_calls++;
            docs_saw_auth =
                (header_value(req.headers, "Authorization") == "Bearer gd-tok");
            resp.status = 302;
            resp.headers.push_back(
                {"Location",
                 "https://doc-00-aa-docs.googleusercontent.com/docs/securesc/dl"});
            return 0;
          }
          if (req.url ==
              "https://doc-00-aa-docs.googleusercontent.com/docs/securesc/dl") {
            cdn_calls++;
            cdn_saw_auth = !header_value(req.headers, "Authorization").empty();
            resp.status = 200;
            resp.body = large_doc;
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, tokens, std::move(transport));
    DriveItem doc_item;
    doc_item.id = "big-doc";
    doc_item.name = "BigSpec.docx";
    doc_item.version = "v42";
    doc_item.export_mime = kDocxMime;
    doc_item.read_only = true;

    ASSERT_EQ(api->resolve_item_size(&doc_item), 0);
    EXPECT_EQ(doc_item.size, kLargeSize);
    EXPECT_EQ(export_calls, 1);
    EXPECT_EQ(meta_links_calls, 1);
    EXPECT_EQ(docs_link_calls, 1);
    EXPECT_EQ(cdn_calls, 1);
    EXPECT_TRUE(docs_saw_auth);
    EXPECT_FALSE(cdn_saw_auth);

    // Subsequent range read must hit export_cache_ (0 additional RPCs).
    std::string tail_buf(8192, '\0');
    struct iovec tiov {
      tail_buf.data(), tail_buf.size()
    };
    IovecSink tsink(&tiov, 1);
    ssize_t n =
        api->download(doc_item, kLargeSize - 8192, 8192, &tsink);
    ASSERT_EQ(n, 8192);
    EXPECT_EQ(tail_buf, large_doc.substr(kLargeSize - 8192, 8192));
    EXPECT_EQ(export_calls, 1);
    EXPECT_EQ(cdn_calls, 1);
  }

  // 2. Missing MIME in exportLinks still returns -EFBIG; untrusted off-origin
  //    exportLinks URL is rejected with -EPROTO without sending Bearer token.
  {
    CloudDriveConfig cfg = make_cfg();
    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    bool evil_called = false;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/export?") != std::string::npos) {
            resp.status = 403;
            resp.body =
                R"({"error":{"errors":[{"reason":"exportSizeLimitExceeded"}]}})";
            return 0;
          }
          if (req.url.find("/files/no-mime?fields=exportLinks") !=
              std::string::npos) {
            resp.status = 200;
            resp.body = R"({"exportLinks":{"text/plain":"https://docs.google.com/dl"}})";
            return 0;
          }
          if (req.url.find("/files/evil-link?fields=exportLinks") !=
              std::string::npos) {
            resp.status = 200;
            resp.body = "{\"exportLinks\":{\"" + kDocxMime +
                        "\":\"https://evil.example/steal\"}}";
            return 0;
          }
          if (req.url.find("evil.example") != std::string::npos) {
            evil_called = true;
            resp.status = 200;
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, tokens, std::move(transport));
    DriveItem no_mime{"no-mime", "a.docx", "root", false, 0, {}, "v1"};
    no_mime.export_mime = kDocxMime;
    EXPECT_EQ(api->resolve_item_size(&no_mime), -EFBIG);

    DriveItem evil_item{"evil-link", "b.docx", "root", false, 0, {}, "v1"};
    evil_item.export_mime = kDocxMime;
    EXPECT_EQ(api->resolve_item_size(&evil_item), -EPROTO);
    EXPECT_FALSE(evil_called);
  }
}

TEST(CloudDriveUtilTest, RetryAfterHttpDateHashesAndCdmcV5Roundtrip) {
  // 1. Retry-After RFC 7231 HTTP-Date parsing (future, past, invalid, seconds).
  EXPECT_EQ(parse_retry_after_us("7"), 7ULL * 1000 * 1000);
  time_t future = time(nullptr) + 30;
  struct tm gm {};
  gmtime_r(&future, &gm);
  char date_buf[64] = {};
  strftime(date_buf, sizeof(date_buf), "%a, %d %b %Y %H:%M:%S GMT", &gm);
  uint64_t parsed_us = parse_retry_after_us(date_buf);
  EXPECT_GE(parsed_us, 25ULL * 1000 * 1000);
  EXPECT_LE(parsed_us, 35ULL * 1000 * 1000);
  EXPECT_EQ(parse_retry_after_us("Sun, 06 Nov 1994 08:49:37 GMT"), 0u);
  EXPECT_EQ(parse_retry_after_us("not-a-date"), 0u);

  // 2. SHA-1 and SHA-256 hex helpers against NIST "abc" test vector.
  std::string abc = "abc";
  struct iovec iov {
    abc.data(), abc.size()
  };
  IovecUploadSource src(&iov, 1);
  std::string sha1, sha256;
  ASSERT_EQ(compute_sha1_hex(&src, 0, src.size(), &sha1), 0);
  ASSERT_EQ(compute_sha256_hex(&src, 0, src.size(), &sha256), 0);
  EXPECT_EQ(sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
  EXPECT_EQ(sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  EXPECT_TRUE(is_hex_sha1(sha1));
  EXPECT_FALSE(is_hex_sha1("short"));
  EXPECT_TRUE(is_hex_sha256(sha256));
  EXPECT_FALSE(is_hex_sha256(sha1));

  // 3. CDMC v5 snapshot roundtrip preserves resource_key, sha1, sha256, and
  //    skip_checksum.
  TempDirGuard dir("cd_cdmc_v5");
  std::string snap = dir.path() + "/meta.bin";
  IdPathCache c1(60ULL * 1000 * 1000, 60ULL * 1000 * 1000);
  DriveItem root{"r1", "/", "", true, 0, {}, ""};
  DriveItem item{"f1", "photo.jpg", "r1", false, 3, {1700000000, 0}, "v1"};
  item.resource_key = "0-rk-v5";
  item.sha1_hash = sha1;
  item.sha256_hash = sha256;
  item.skip_checksum = true;
  c1.put("/", root);
  c1.put("/photo.jpg", item);
  ASSERT_EQ(c1.save_snapshot(snap, Provider::kGoogleDrive, "scope-v5", "tok5"),
            0);

  IdPathCache c2(60ULL * 1000 * 1000, 60ULL * 1000 * 1000);
  std::string tok;
  ASSERT_EQ(c2.load_snapshot(snap, Provider::kGoogleDrive, "scope-v5", 3600,
                             true, &tok),
            2);
  EXPECT_EQ(tok, "tok5");
  DriveItem loaded;
  ASSERT_TRUE(c2.get("/photo.jpg", &loaded));
  EXPECT_EQ(loaded.resource_key, "0-rk-v5");
  EXPECT_EQ(loaded.sha1_hash, sha1);
  EXPECT_EQ(loaded.sha256_hash, sha256);
  EXPECT_TRUE(loaded.skip_checksum);
}

TEST(CloudDriveConfigTest, Batch12NewProtocolAndCacheOptionsRoundtrip) {
  const std::string raw = R"({
    "provider": "onedrive",
    "client_id": "cid",
    "refresh_token": "rt",
    "upload_cutoff": 0,
    "hash_type": "SHA256",
    "custom_host": "https://cdn-proxy.example.com/",
    "copy_shortcut_content": true,
    "skip_checksum_gphotos": true,
    "auth_owner_only": true,
    "use_created_date": true,
    "use_shared_date": true,
    "size_as_quota": true,
    "fast_list_bug_fix": false,
    "list_chunk": 250,
    "upload_concurrency": 8,
    "low_bandwidth_upload_mode": true,
    "read_cache": true,
    "read_cache_max_age_sec": 900,
    "read_cache_read_ahead": 4194304
  })";
  CloudDriveConfig cfg;
  std::string err;
  ASSERT_EQ(parse_cloud_drive_config(raw, &cfg, &err), 0) << err;
  EXPECT_EQ(cfg.upload_cutoff, 0u);
  EXPECT_EQ(cfg.hash_type, "sha256");
  EXPECT_EQ(cfg.custom_host, "https://cdn-proxy.example.com");
  EXPECT_TRUE(cfg.copy_shortcut_content);
  EXPECT_TRUE(cfg.skip_checksum_gphotos);
  EXPECT_TRUE(cfg.auth_owner_only);
  EXPECT_TRUE(cfg.use_created_date);
  EXPECT_TRUE(cfg.use_shared_date);
  EXPECT_TRUE(cfg.size_as_quota);
  EXPECT_FALSE(cfg.fast_list_bug_fix);
  EXPECT_EQ(cfg.list_chunk, 250u);
  EXPECT_EQ(cfg.upload_concurrency, 8u);
  EXPECT_TRUE(cfg.low_bandwidth_upload_mode);
  EXPECT_EQ(cfg.read_cache_max_age_sec, 900u);
  EXPECT_EQ(cfg.read_cache_read_ahead, 4ULL * 1024 * 1024);

  CloudDriveConfig rt;
  ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &rt, &err), 0) << err;
  EXPECT_EQ(rt.upload_cutoff, 0u);
  EXPECT_EQ(rt.hash_type, "sha256");
  EXPECT_EQ(rt.custom_host, "https://cdn-proxy.example.com");
  EXPECT_TRUE(rt.copy_shortcut_content);
  EXPECT_TRUE(rt.skip_checksum_gphotos);
  EXPECT_TRUE(rt.auth_owner_only);
  EXPECT_TRUE(rt.use_created_date);
  EXPECT_TRUE(rt.use_shared_date);
  EXPECT_TRUE(rt.size_as_quota);
  EXPECT_FALSE(rt.fast_list_bug_fix);
  EXPECT_EQ(rt.list_chunk, 250u);
  EXPECT_EQ(rt.upload_concurrency, 8u);
  EXPECT_TRUE(rt.low_bandwidth_upload_mode);
  EXPECT_EQ(rt.read_cache_max_age_sec, 900u);
  EXPECT_EQ(rt.read_cache_read_ahead, 4ULL * 1024 * 1024);

  // Invalid hash_type rejected.
  const std::string bad_hash = R"({
    "provider": "onedrive",
    "client_id": "cid",
    "refresh_token": "rt",
    "hash_type": "crc999"
  })";
  CloudDriveConfig bad_cfg;
  EXPECT_EQ(parse_cloud_drive_config(bad_hash, &bad_cfg, &err), -EINVAL);
}

TEST(CloudDriveApiTest, GlobalPacerCooldownBroadcastAcrossStores) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.drive_id = "drv-cool";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0);

  // tps_limit == 0 still creates a process-wide pacer for throttle cooldowns.
  auto shared = make_cloud_drive_shared(cfg);
  ASSERT_NE(shared->pacer, nullptr);
  EXPECT_EQ(shared->pacer->rate(), 0u);

  int api1_calls = 0;
  auto t1 = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &, HttpResponse &resp) {
        api1_calls++;
        if (api1_calls == 1) {
          resp.status = 429;
          resp.headers.push_back({"Retry-After", "1"});
          resp.body = R"({"error":{"code":"activityLimitReached"}})";
          return 0;
        }
        resp.status = 200;
        resp.body = R"({"id":"i1","name":"a.txt","size":1,"file":{}})";
        return 0;
      });
  auto api1 = new_onedrive_api(cfg, shared->tokens, std::move(t1),
                               shared->download_urls);
  static_cast<CloudApiBase *>(api1.get())->set_retry_policy({4, 25000, 30000});
  api1->set_pacer(shared->pacer);

  DriveItem item;
  ASSERT_EQ(api1->get_item("i1", &item), 0);
  EXPECT_EQ(api1_calls, 2);
  EXPECT_GE(shared->pacer->cooldown_events(), 1u);

  // Direct broadcast test: a second caller calling acquire() waits for
  // cooldown even when rate == 0.
  auto t0 = std::chrono::steady_clock::now();
  shared->pacer->notify_throttle(30000);
  shared->pacer->acquire();
  auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
  EXPECT_GE(elapsed_ms, 20);
}

TEST(CloudDriveApiTest, OneDriveBatch12EdgeFixesAndOptions) {
  auto make_cfg = []() {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "od-tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.drive_id = "drv-b12";
    std::string err;
    EXPECT_EQ(cfg.finalize(&err), 0) << err;
    return cfg;
  };

  // 1. HTTP 509 retry + HTTP 401 "Unable to initialize RPS" retry WITHOUT
  //    token refresh + nested innerError.code == "pathIsTooLong" -> -ENAMETOOLONG
  //    + list_chunk=$top + POST /copy?@microsoft.graph.conflictBehavior=replace
  //    + Prefer: respond-async, bypass-shared-lock.
  {
    CloudDriveConfig cfg = make_cfg();
    cfg.list_chunk = 50;
    cfg.bypass_shared_lock = true;
    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    int token_refresh_calls = 0;
    int get_attempts = 0;
    bool saw_list_top_50 = false;
    bool saw_copy_replace_and_prefer = false;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/oauth2/v2.0/token") != std::string::npos) {
            token_refresh_calls++;
            resp.status = 200;
            resp.body = R"({"access_token":"refreshed","expires_in":3600})";
            return 0;
          }
          if (req.url.find("/items/retry-item") != std::string::npos) {
            get_attempts++;
            if (get_attempts == 1) {
              resp.status = 509;
              resp.body = R"({"error":{"code":"bandwidthLimitExceeded"}})";
              return 0;
            }
            if (get_attempts == 2) {
              resp.status = 401;
              resp.body =
                  R"({"error":{"code":"unauthenticated","message":"Unable to initialize RPS"}})";
              return 0;
            }
            resp.status = 200;
            resp.body = R"({"id":"retry-item","name":"ok.bin","size":4,"file":{}})";
            return 0;
          }
          if (req.url.find("/items/long-path") != std::string::npos) {
            resp.status = 400;
            resp.body =
                R"({"error":{"code":"invalidRequest","innerError":{"innerError":{"code":"pathIsTooLong"}}}})";
            return 0;
          }
          if (req.url.find("/items/root-id/children") != std::string::npos) {
            saw_list_top_50 = (req.url.find("$top=50") != std::string::npos);
            resp.status = 200;
            resp.body = R"({"value":[]})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/items/src-1/copy") != std::string::npos) {
            bool has_replace =
                req.url.find("@microsoft.graph.conflictBehavior=replace") !=
                std::string::npos;
            std::string prefer = header_value(req.headers, "Prefer");
            saw_copy_replace_and_prefer =
                has_replace &&
                prefer.find("respond-async") != std::string::npos &&
                prefer.find("bypass-shared-lock") != std::string::npos;
            resp.status = 200;
            resp.body = R"({"id":"dst-1","name":"dst.bin","size":4,"file":{}})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_onedrive_api(cfg, tokens, std::move(transport));
    static_cast<CloudApiBase *>(api.get())->set_retry_policy({6, 1, 10});

    DriveItem it;
    ASSERT_EQ(api->get_item("retry-item", &it), 0);
    EXPECT_EQ(get_attempts, 3);
    EXPECT_EQ(token_refresh_calls, 0);

    EXPECT_EQ(api->get_item("long-path", &it), -ENAMETOOLONG);

    std::vector<DriveItem> children;
    std::string tok;
    ASSERT_EQ(api->list_children("root-id", &children, &tok), 0);
    EXPECT_TRUE(saw_list_top_50);

    DriveItem src{"src-1", "src.bin", "root-id", false, 4, {}, "v1"};
    DriveItem copied;
    ASSERT_EQ(api->copy(src, "root-id", "dst.bin", &copied), 0);
    EXPECT_TRUE(saw_copy_replace_and_prefer);
  }

  // 2. upload_cutoff=0 forces createUploadSession for non-empty small file,
  //    hash_type="sha256" verifies SHA-256 (case-insensitive uppercase Graph),
  //    and custom_host rewrites download CDN host without leaking Authorization.
  {
    CloudDriveConfig cfg = make_cfg();
    cfg.upload_cutoff = 0;
    cfg.hash_type = "sha256";
    cfg.custom_host = "https://cdn-proxy.example.com";
    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");

    bool used_session = false;
    bool saw_simple_put = false;
    std::string downloaded_url;
    bool download_saw_auth = false;
    std::string data = "abc";
    // Uppercase SHA-256 of "abc" as returned by Microsoft Graph.
    const std::string abc_sha256_upper =
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPost &&
              req.url.find("/createUploadSession") != std::string::npos) {
            used_session = true;
            resp.status = 200;
            resp.body = R"({"uploadUrl":"https://up.example/sess1"})";
            return 0;
          }
          if (req.method == HttpMethod::kPut &&
              req.url == "https://up.example/sess1") {
            resp.status = 201;
            resp.body =
                "{\"id\":\"f-up\",\"name\":\"a.bin\",\"size\":3,\"cTag\":\"v1\","
                "\"file\":{\"hashes\":{\"sha256Hash\":\"" +
                abc_sha256_upper +
                "\"}},\"@microsoft.graph.downloadUrl\":\"https://orig.cdn.ms/dl/1?tempauth=xyz\"}";
            return 0;
          }
          if (req.method == HttpMethod::kPut &&
              req.url.find("/content") != std::string::npos) {
            saw_simple_put = true;
            resp.status = 201;
            resp.body = R"({"id":"f-empty","name":"e.bin","size":0,"file":{}})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.rfind("https://cdn-proxy.example.com/dl/1?tempauth=xyz",
                            0) == 0) {
            downloaded_url = req.url;
            download_saw_auth =
                !header_value(req.headers, "Authorization").empty();
            resp.status = 206;
            resp.body = data;
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_onedrive_api(cfg, tokens, std::move(transport));
    struct iovec iov {
      data.data(), data.size()
    };
    IovecUploadSource src(&iov, 1);
    DriveItem out;
    ASSERT_EQ(api->upload_new("root-id", "a.bin", &src, &out), 0);
    EXPECT_TRUE(used_session);
    EXPECT_FALSE(saw_simple_put);
    EXPECT_EQ(out.sha256_hash,
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // 0-byte file still uses simple PUT even when upload_cutoff == 0.
    struct iovec ziov {
      nullptr, 0
    };
    IovecUploadSource zsrc(&ziov, 0);
    DriveItem empty_out;
    ASSERT_EQ(api->upload_new("root-id", "e.bin", &zsrc, &empty_out), 0);
    EXPECT_TRUE(saw_simple_put);

    // Download goes through custom_host without Authorization header.
    char buf[8] = {};
    struct iovec diov {
      buf, 3
    };
    IovecSink dsink(&diov, 1);
    ASSERT_EQ(api->download(out, 0, 3, &dsink), 3);
    EXPECT_EQ(std::string(buf, 3), "abc");
    EXPECT_EQ(downloaded_url,
              "https://cdn-proxy.example.com/dl/1?tempauth=xyz");
    EXPECT_FALSE(download_saw_auth);
  }
}

TEST(CloudDriveAuthorizeTest, SharePointSiteUrlParseAndResolve) {
  std::string host, path;
  ASSERT_TRUE(parse_sharepoint_site_url(
      "https://contoso.sharepoint.com/sites/eng-team/", &host, &path));
  EXPECT_EQ(host, "contoso.sharepoint.com");
  EXPECT_EQ(path, "/sites/eng-team");

  ASSERT_TRUE(parse_sharepoint_site_url("contoso.sharepoint.com:/teams/ops",
                                        &host, &path));
  EXPECT_EQ(host, "contoso.sharepoint.com");
  EXPECT_EQ(path, "/teams/ops");

  ASSERT_TRUE(parse_sharepoint_site_url("https://contoso.sharepoint.com/",
                                        &host, &path));
  EXPECT_EQ(host, "contoso.sharepoint.com");
  EXPECT_TRUE(path.empty());

  EXPECT_FALSE(parse_sharepoint_site_url("   ", &host, &path));

  bool hit_site_lookup = false;
  bool hit_site_drives = false;
  FakeHttpTransport transport(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.url.find("/sites/contoso.sharepoint.com:/sites/eng-team?") !=
            std::string::npos) {
          hit_site_lookup = true;
          resp.status = 200;
          resp.body =
              R"({"id":"contoso.sharepoint.com,guid-1,guid-2","name":"eng-team","displayName":"Engineering","webUrl":"https://contoso.sharepoint.com/sites/eng-team"})";
          return 0;
        }
        if (req.url.find(
                "/sites/contoso.sharepoint.com%2Cguid-1%2Cguid-2/drives") !=
            std::string::npos) {
          hit_site_drives = true;
          resp.status = 200;
          resp.body =
              R"({"value":[{"id":"b!sp-drive-1","name":"Documents","driveType":"documentLibrary","webUrl":"https://contoso.sharepoint.com/sites/eng-team/Shared%20Documents"}]})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  DiscoveredSharePointSite site;
  std::vector<DiscoveredOneDrive> drives;
  std::string err;
  ASSERT_EQ(resolve_sharepoint_site_by_url(
                &transport, "https://graph.microsoft.com/v1.0", "tok-sp",
                "https://contoso.sharepoint.com/sites/eng-team", &site, &drives,
                &err),
            0)
      << err;
  EXPECT_TRUE(hit_site_lookup);
  EXPECT_TRUE(hit_site_drives);
  EXPECT_EQ(site.site_id, "contoso.sharepoint.com,guid-1,guid-2");
  ASSERT_EQ(drives.size(), 1u);
  EXPECT_EQ(drives[0].drive_id, "b!sp-drive-1");
  EXPECT_EQ(drives[0].site_id, site.site_id);
  EXPECT_EQ(drives[0].site_name, "Engineering");
}

TEST(CloudDriveApiTest, GoogleDriveBatch12FastListBugFixResourceKeyAndOptions) {
  auto make_cfg = []() {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    std::string err;
    EXPECT_EQ(cfg.finalize(&err), 0) << err;
    return cfg;
  };

  // 1. FastListBugFix (#149522397): multi-parent OR query spuriously returns 0
  //    items -> retries individually, recovers all files, and shrinks grouping
  //    to 1. Plus incompleteSearch=true prevents freezing truncated dir cache.
  {
    CloudDriveConfig cfg = make_cfg();
    cfg.fast_list = true;
    cfg.fast_list_bug_fix = true;
    auto shared = make_cloud_drive_shared(cfg);
    int multi_parent_queries = 0;
    int single_parent_queries = 0;
    int incomplete_list_calls = 0;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?") != std::string::npos) {
            std::string dec = url_decode(req.url);
            if (dec.find("'inc-dir' in parents") != std::string::npos) {
              incomplete_list_calls++;
              resp.status = 200;
              resp.body =
                  R"({"incompleteSearch":true,"files":[{"id":"p1","name":"partial.txt","mimeType":"text/plain","size":"5","modifiedTime":"2026-01-01T00:00:00Z","parents":["inc-dir"]}]})";
              return 0;
            }
            if (dec.find(" or ") != std::string::npos) {
              // Simulate Google Drive empty-batch bug on multi-parent queries!
              multi_parent_queries++;
              resp.status = 200;
              resp.body = R"({"files":[]})";
              return 0;
            }
            single_parent_queries++;
            resp.status = 200;
            if (dec.find("'root-id' in parents") != std::string::npos) {
              resp.body =
                  R"({"files":[
                    {"id":"dA","name":"dirA","mimeType":"application/vnd.google-apps.folder","parents":["root-id"]},
                    {"id":"dB","name":"dirB","mimeType":"application/vnd.google-apps.folder","parents":["root-id"]}
                  ]})";
            } else if (dec.find("'dA' in parents") != std::string::npos) {
              resp.body =
                  R"({"files":[
                    {"id":"fA","name":"a.txt","mimeType":"text/plain","size":"10","parents":["dA"]},
                    {"id":"dA1","name":"subA","mimeType":"application/vnd.google-apps.folder","parents":["dA"]}
                  ]})";
            } else if (dec.find("'dB' in parents") != std::string::npos) {
              resp.body =
                  R"({"files":[
                    {"id":"fB","name":"b.txt","mimeType":"text/plain","size":"20","parents":["dB"]},
                    {"id":"dB1","name":"subB","mimeType":"application/vnd.google-apps.folder","parents":["dB"]}
                  ]})";
            } else if (dec.find("'dA1' in parents") != std::string::npos) {
              resp.body =
                  R"({"files":[{"id":"fA1","name":"deep.txt","mimeType":"text/plain","size":"3","parents":["dA1"]}]})";
            } else {
              resp.body = R"({"files":[]})";
            }
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    DriveItem root{"root-id", "/", "", true, 0, {}, ""};
    ASSERT_EQ(api->fast_list_tree(root, shared->id_cache.get(), nullptr), 0);
    // Multi-parent bug fired once on (dA or dB); after individual retry
    // confirmed the bug, grouping shrank to 1 so (dA1, dB1) never used OR!
    EXPECT_EQ(multi_parent_queries, 1);
    EXPECT_GE(single_parent_queries, 5);
    DriveItem found;
    ASSERT_TRUE(shared->id_cache->get("/dirA/a.txt", &found));
    EXPECT_EQ(found.id, "fA");
    ASSERT_TRUE(shared->id_cache->get("/dirB/b.txt", &found));
    EXPECT_EQ(found.id, "fB");
    ASSERT_TRUE(shared->id_cache->get("/dirA/subA/deep.txt", &found));
    EXPECT_EQ(found.id, "fA1");

    // incompleteSearch=true must NOT mark directory complete in IdPathCache.
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    shared->id_cache->put("/inc", {"inc-dir", "inc", "root-id", true, 0, {}, ""});
    ObjectList out1, out2;
    ASSERT_EQ(store.list_dir("/inc", out1), 0);
    ASSERT_EQ(out1.size(), 1u);
    EXPECT_EQ(out1[0].name(), "partial.txt");
    ASSERT_EQ(store.list_dir("/inc", out2), 0);
    EXPECT_EQ(incomplete_list_calls, 2);
  }

  // 2. Dynamic per-item resourceKey, teamDriveFileLimitExceeded fast-fail,
  //    copy_shortcut_content, sha1/sha256 xattrs, skip_checksum_gphotos,
  //    auth_owner_only, use_created_date, size_as_quota, list_chunk.
  {
    CloudDriveConfig cfg = make_cfg();
    cfg.expose_shortcuts = true;
    cfg.copy_shortcut_content = true;
    cfg.skip_checksum_gphotos = true;
    cfg.auth_owner_only = true;
    cfg.use_created_date = true;
    cfg.size_as_quota = true;
    cfg.list_chunk = 77;
    auto shared = make_cloud_drive_shared(cfg);

    bool saw_owner_and_chunk = false;
    bool saw_download_rk = false;
    bool saw_copy_target_and_rk = false;
    int td_limit_calls = 0;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?") != std::string::npos) {
            std::string dec = url_decode(req.url);
            saw_owner_and_chunk =
                dec.find("'me' in owners") != std::string::npos &&
                dec.find("pageSize=77") != std::string::npos;
            resp.status = 200;
            resp.body =
                R"({"files":[
                  {
                    "id":"f-rk",
                    "name":"pic.jpg",
                    "mimeType":"image/jpeg",
                    "size":"100",
                    "quotaBytesUsed":"256",
                    "createdTime":"2024-05-06T07:08:09Z",
                    "modifiedTime":"2026-01-01T00:00:00Z",
                    "md5Checksum":"00000000000000000000000000000000",
                    "sha1Checksum":"A9993E364706816ABA3E25717850C26C9CD0D89D",
                    "sha256Checksum":"BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
                    "resourceKey":"rk-pic",
                    "spaces":["photos"],
                    "parents":["root-id"]
                  },
                  {
                    "id":"sc-1",
                    "name":"link.bin",
                    "mimeType":"application/vnd.google-apps.shortcut",
                    "shortcutDetails":{"targetId":"tgt-99","targetMimeType":"application/octet-stream","targetResourceKey":"rk-tgt"},
                    "parents":["root-id"]
                  }
                ]})";
            return 0;
          }
          if (req.url.find("/files/f-rk?alt=media") != std::string::npos) {
            saw_download_rk =
                header_value(req.headers, "X-Goog-Drive-Resource-Keys")
                    .find("f-rk/rk-pic") != std::string::npos;
            resp.status = 206;
            resp.body = "IMG";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/files/tgt-99/copy") != std::string::npos) {
            saw_copy_target_and_rk =
                header_value(req.headers, "X-Goog-Drive-Resource-Keys")
                    .find("tgt-99/rk-tgt") != std::string::npos;
            resp.status = 200;
            resp.body =
                R"({"id":"copied-99","name":"cloned.bin","mimeType":"application/octet-stream","size":"12","parents":["root-id"]})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/upload/drive/v3/files") != std::string::npos) {
            if (req.body.find("td_full.bin") != std::string::npos) {
              td_limit_calls++;
              resp.status = 403;
              resp.body =
                  R"({"error":{"errors":[{"reason":"teamDriveFileLimitExceeded"}]}})";
              return 0;
            }
            // Google Photos upload returns a different MD5; skip_checksum_gphotos
            // must allow it without -EIO.
            resp.status = 200;
            resp.body =
                R"({"id":"gphoto-1","name":"gp.jpg","mimeType":"image/jpeg","size":"3","md5Checksum":"11111111111111111111111111111111","spaces":["photos"],"parents":["root-id"]})";
            return 0;
          }
          if (req.url.find("/files/tgt-99?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"tgt-99","name":"real.bin","mimeType":"application/octet-stream","size":"12","parents":["root-id"]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    static_cast<CloudApiBase *>(api.get())->set_retry_policy({5, 1, 10});

    // Fast-fail on teamDriveFileLimitExceeded (1 call -> -ENOSPC).
    std::string payload = "abc";
    struct iovec uiov {
      payload.data(), payload.size()
    };
    IovecUploadSource usrc(&uiov, 1);
    DriveItem up_out;
    EXPECT_EQ(api->upload_new("root-id", "td_full.bin", &usrc, &up_out),
              -ENOSPC);
    EXPECT_EQ(td_limit_calls, 1);

    // Google Photos upload ignores server MD5 re-encoding mismatch.
    ASSERT_EQ(api->upload_new("root-id", "gp.jpg", &usrc, &up_out), 0);
    EXPECT_TRUE(up_out.skip_checksum);

    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    shared->id_cache->put("/", {"root-id", "/", "", true, 0, {}, ""});

    ObjectList listing;
    ASSERT_EQ(store.list_dir("/", listing), 0);
    EXPECT_TRUE(saw_owner_and_chunk);

    // size_as_quota & use_created_date reflected in cached DriveItem.
    DriveItem pic;
    ASSERT_TRUE(shared->id_cache->get("/pic.jpg", &pic));
    EXPECT_EQ(pic.size, 256u);
    struct timespec expected_ct {};
    ASSERT_TRUE(parse_rfc3339("2024-05-06T07:08:09Z", &expected_ct));
    EXPECT_EQ(pic.mtime.tv_sec, expected_ct.tv_sec);
    EXPECT_TRUE(pic.skip_checksum);

    // xattrs expose sha1, sha256, and resource_key.
    char xbuf[128] = {};
    int xn = store.get_xattr("/pic.jpg", "user.clouddrive.sha1", xbuf,
                             sizeof(xbuf));
    ASSERT_GT(xn, 0);
    EXPECT_EQ(std::string(xbuf, xn),
              "a9993e364706816aba3e25717850c26c9cd0d89d");
    xn = store.get_xattr("/pic.jpg", "user.clouddrive.sha256", xbuf,
                         sizeof(xbuf));
    ASSERT_GT(xn, 0);
    EXPECT_EQ(std::string(xbuf, xn),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    xn = store.get_xattr("/pic.jpg", "user.clouddrive.resource_key", xbuf,
                         sizeof(xbuf));
    ASSERT_GT(xn, 0);
    EXPECT_EQ(std::string(xbuf, xn), "rk-pic");

    // Download attaches dynamic X-Goog-Drive-Resource-Keys header.
    char dbuf[4] = {};
    struct iovec diov {
      dbuf, 3
    };
    ASSERT_EQ(store.get_object_range("/pic.jpg", &diov, 1, 0), 3);
    EXPECT_TRUE(saw_download_rk);

    // copy_shortcut_content copies targetId ("tgt-99") with targetResourceKey.
    ASSERT_EQ(store.copy_object("/link.bin", "/cloned.bin"), 0);
    EXPECT_TRUE(saw_copy_target_and_rk);
  }
}

TEST(CloudDriveApiTest, BaiduBatch12BakServersUploadIdExpiryHeadWarmupAndLowBw) {
  // 1. bak_servers failover + mid-upload uploadid expiry restart (omitting
  //    content-md5/slice-md5 on retry) + submitted local_mtime preservation.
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
    ASSERT_EQ(cfg.finalize(&err), 0);

    int precreate_calls = 0;
    bool retry_precreate_omitted_md5 = false;
    bool hit_primary_host = false;
    bool hit_bak_host = false;
    bool expired_once = false;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("method=precreate") != std::string::npos) {
            precreate_calls++;
            if (precreate_calls == 2) {
              retry_precreate_omitted_md5 =
                  req.body.find("content-md5=") == std::string::npos &&
                  req.body.find("slice-md5=") == std::string::npos;
            }
            resp.status = 200;
            resp.body = "{\"errno\":0,\"return_type\":1,\"uploadid\":\"uid-" +
                        std::to_string(precreate_calls) + "\"}";
            return 0;
          }
          if (req.url.find("method=locateupload") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"servers":[{"server":"https://primary-bad.pcs.baidu.com"}],"bak_servers":[{"server":"https://bak-good.pcs.baidu.com"}]})";
            return 0;
          }
          if (req.url.find("/pcs/superfile2") != std::string::npos) {
            if (req.url.rfind("https://primary-bad.pcs.baidu.com", 0) == 0) {
              hit_primary_host = true;
              resp.status = 502;
              return 0;
            }
            if (req.url.rfind("https://bak-good.pcs.baidu.com", 0) == 0) {
              hit_bak_host = true;
              if (!expired_once &&
                  req.url.find("uploadid=uid-1") != std::string::npos &&
                  req.url.find("partseq=1") != std::string::npos) {
                expired_once = true;
                resp.status = 400;
                resp.body =
                    R"({"error_code":31299,"error_msg":"uploadid invalid or expired"})";
                return 0;
              }
              resp.status = 200;
              resp.body = R"({"errno":0})";
              return 0;
            }
          }
          if (req.url.find("method=create") != std::string::npos) {
            EXPECT_NE(req.body.find("uploadid=uid-2"), std::string::npos);
            EXPECT_NE(req.body.find("local_mtime="), std::string::npos);
            resp.status = 200;
            // Intentionally return a stale wall-clock mtime (1000000); client
            // must preserve its submitted local_mtime!
            resp.body =
                R"({"errno":0,"fs_id":8888,"path":"/recover.bin","size":2048,"mtime":1000000,"isdir":0,"md5":"deadbeef"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_baidu_drive_api(cfg, tokens, std::move(transport));
    static_cast<CloudApiBase *>(api.get())->set_retry_policy({2, 1, 10});

    std::string data(2048, 'Z');
    struct iovec iov {
      data.data(), data.size()
    };
    IovecUploadSource src(&iov, 1);
    DriveItem out;
    time_t before = time(nullptr);
    ASSERT_EQ(api->upload_new("/", "recover.bin", &src, &out), 0);
    time_t after = time(nullptr);

    EXPECT_TRUE(hit_primary_host);
    EXPECT_TRUE(hit_bak_host);
    EXPECT_EQ(precreate_calls, 2);
    EXPECT_TRUE(retry_precreate_omitted_md5);
    EXPECT_GE(out.mtime.tv_sec, before - 1);
    EXPECT_LE(out.mtime.tv_sec, after + 1);
  }

  // 2. low_bandwidth_upload_mode on SVIP keeps 4 MiB slices for 10 MiB file
  //    (3 slices instead of 1 x 32 MiB) + HEAD 302 warmup with 405->GET fallback.
  {
    INIT_PHOTON();
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "ak";
    cfg.client_secret = "sk";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.low_bandwidth_upload_mode = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0);

    int superfile_slices = 0;
    int head_warmups = 0;
    int get_fallback_warmups = 0;
    auto dl_cache = std::make_shared<DownloadUrlCache>();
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
            resp.body = R"({"errno":0,"return_type":1,"uploadid":"lb-uid"})";
            return 0;
          }
          if (req.url.find("method=locateupload") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"servers":[{"server":"https://d.pcs.baidu.com"}]})";
            return 0;
          }
          if (req.url.find("/pcs/superfile2") != std::string::npos) {
            superfile_slices++;
            resp.status = 200;
            resp.body = R"({"errno":0})";
            return 0;
          }
          if (req.url.find("method=create") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"errno":0,"fs_id":10,"path":"/lb.bin","size":10485760,"isdir":0})";
            return 0;
          }
          if (req.url.find("method=filemetas") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"errno":0,"list":[
                  {"fs_id":101,"dlink":"https://d.pcs.baidu.com/dl/101"},
                  {"fs_id":102,"dlink":"https://d.pcs.baidu.com/dl/102"}
                ]})";
            return 0;
          }
          if (req.url.find("/dl/101") != std::string::npos) {
            if (req.method == HttpMethod::kHead) {
              head_warmups++;
              resp.status = 302;
              resp.headers.push_back({"Location", "https://cdn.baidu/101"});
              return 0;
            }
          }
          if (req.url.find("/dl/102") != std::string::npos) {
            if (req.method == HttpMethod::kHead) {
              head_warmups++;
              resp.status = 405;
              return 0;
            }
            if (req.method == HttpMethod::kGet &&
                header_value(req.headers, "Range") == "bytes=0-0") {
              get_fallback_warmups++;
              resp.status = 302;
              resp.headers.push_back({"Location", "https://cdn.baidu/102"});
              return 0;
            }
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_baidu_drive_api(cfg, tokens, std::move(transport), dl_cache);
    VirtualZeroUploadSource ten_mb(10ULL * 1024 * 1024);
    DriveItem out;
    ASSERT_EQ(api->upload_new("/", "lb.bin", &ten_mb, &out), 0);
    EXPECT_EQ(superfile_slices, 3);  // 4+4+2 MiB instead of 1x32 MiB

    DriveItem i1{"/a.bin", "a.bin", "/", false, 100, {}, "v1", 101};
    DriveItem i2{"/b.bin", "b.bin", "/", false, 100, {}, "v2", 102};
    ASSERT_EQ(api->prefetch_download_urls({i1, i2}), 0);
    EXPECT_EQ(head_warmups, 2);
    EXPECT_EQ(get_fallback_warmups, 1);
    std::string u1, u2;
    EXPECT_TRUE(dl_cache->get("/a.bin", "v1", &u1));
    EXPECT_EQ(u1, "https://cdn.baidu/101");
    EXPECT_TRUE(dl_cache->get("/b.bin", "v2", &u2));
    EXPECT_EQ(u2, "https://cdn.baidu/102");
  }
}

TEST(CloudDriveReadCacheTest, TtlEvictionAndAsyncSequentialReadAhead) {
  INIT_PHOTON();
  TempDirGuard dir("cd_rc_ttl_ra");

  // 1. Deterministic TTL eviction via evict_expired(max_age, now_sec).
  {
    SparseReadCache rc(dir.path() + "/ttl", 1024 * 1024, 64 * 1024);
    ASSERT_EQ(rc.init(), 0);
    std::string blk(64 * 1024, 'T');
    std::string k1 = SparseReadCache::make_key(Provider::kOneDrive, "id1", "v1");
    ASSERT_EQ(rc.write_aligned_blocks(k1, "id1", blk.size(), 0, blk.data(),
                                      blk.size()),
              0);
    EXPECT_EQ(rc.entry_count(), 1u);
    uint64_t now = static_cast<uint64_t>(time(nullptr));
    EXPECT_EQ(rc.evict_expired(60, now + 10), 0u);
    EXPECT_EQ(rc.entry_count(), 1u);
    EXPECT_EQ(rc.evict_expired(60, now + 120), 1u);
    EXPECT_EQ(rc.entry_count(), 0u);
    EXPECT_EQ(rc.total_present_bytes(), 0u);
  }

  // 2. Sequential async read-ahead populates upcoming blocks into SparseReadCache.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.read_cache = true;
    cfg.read_cache_dir = dir.path() + "/ra";
    cfg.read_cache_max_bytes = 4ULL * 1024 * 1024;
    cfg.read_cache_block_size = 64ULL * 1024;
    cfg.read_cache_max_age_sec = 300;
    cfg.read_cache_read_ahead = 128ULL * 1024;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0);

    const size_t kFileSize = 256ULL * 1024;
    std::string file_data(kFileSize, '\0');
    for (size_t i = 0; i < kFileSize; i++) {
      file_data[i] = static_cast<char>('A' + (i % 26));
    }

    std::atomic<int> dl_calls{0};
    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", {"root", "/", "", true, 0, {}, ""});
    shared->id_cache->put(
        "/seq.bin", {"f-seq", "seq.bin", "root", false, kFileSize, {}, "v-seq"});

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/files/f-seq?alt=media") != std::string::npos) {
            dl_calls.fetch_add(1);
            std::string rng = header_value(req.headers, "Range");
            uint64_t s = 0, e = 0;
            if (sscanf(rng.c_str(), "bytes=%lu-%lu", &s, &e) == 2 &&
                s <= e && e < file_data.size()) {
              resp.status = 206;
              resp.body = file_data.substr(s, e - s + 1);
              return 0;
            }
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    // Read block 0 [0, 64 KiB): misses cache, fills block 0, and launches async
    // read-ahead for blocks 1 & 2 [64 KiB, 192 KiB).
    std::string b0(64 * 1024, '\0');
    struct iovec iov0 {
      b0.data(), b0.size()
    };
    ASSERT_EQ(store.get_object_range("/seq.bin", &iov0, 1, 0),
              static_cast<ssize_t>(b0.size()));
    EXPECT_EQ(b0, file_data.substr(0, 64 * 1024));

    // Yield briefly so the background Photon read-ahead coroutine completes.
    std::string rc_key =
        SparseReadCache::make_key(Provider::kGoogleDrive, "f-seq", "v-seq");
    for (int w = 0; w < 100; w++) {
      if (shared->read_cache->has_range(rc_key, kFileSize, 64 * 1024,
                                        128 * 1024)) {
        break;
      }
      sleep_us(5000);
    }
    EXPECT_TRUE(
        shared->read_cache->has_range(rc_key, kFileSize, 64 * 1024, 128 * 1024));
    int calls_after_ra = dl_calls.load();
    EXPECT_EQ(calls_after_ra, 2);  // block 0 fill + 128 KiB read-ahead span

    // Reading block 1 [64 KiB, 128 KiB) must be a local cache hit!
    std::string b1(64 * 1024, '\0');
    struct iovec iov1 {
      b1.data(), b1.size()
    };
    uint64_t hits_before = shared->read_cache->hits();
    ASSERT_EQ(store.get_object_range("/seq.bin", &iov1, 1, 64 * 1024),
              static_cast<ssize_t>(b1.size()));
    EXPECT_EQ(b1, file_data.substr(64 * 1024, 64 * 1024));
    EXPECT_EQ(shared->read_cache->hits(), hits_before + 1);
  }
}

TEST(CloudDriveConfigTest, Category3ProtocolAndAuthConfigRoundtrip) {
  // 1. Google Drive: defaults & explicit overrides.
  {
    std::string raw = R"({
      "provider": "gdrive",
      "client_id": "cid",
      "client_secret": "csec",
      "refresh_token": "rt",
      "import_formats": "docx,csv,md:document",
      "allow_import_name_change": true,
      "metadata_owner": true,
      "metadata_permissions": true,
      "metadata_labels": true
    })";
    CloudDriveConfig cfg;
    std::string err;
    ASSERT_EQ(parse_cloud_drive_config(raw, &cfg, &err), 0) << err;
    EXPECT_EQ(cfg.upload_cutoff, 5ULL * 1024 * 1024);
    EXPECT_FALSE(cfg.upload_cutoff_explicit);
    EXPECT_EQ(cfg.import_formats, "docx,csv,md:document");
    EXPECT_TRUE(cfg.allow_import_name_change);
    EXPECT_TRUE(cfg.metadata_owner);
    EXPECT_TRUE(cfg.metadata_permissions);
    EXPECT_TRUE(cfg.metadata_labels);

    std::string dumped = cfg.to_json();
    CloudDriveConfig cfg2;
    ASSERT_EQ(parse_cloud_drive_config(dumped, &cfg2, &err), 0) << err;
    EXPECT_EQ(cfg2.upload_cutoff, 5ULL * 1024 * 1024);
    EXPECT_EQ(cfg2.import_formats, "docx,csv,md:document");
    EXPECT_TRUE(cfg2.allow_import_name_change);
    EXPECT_TRUE(cfg2.metadata_owner);
    EXPECT_TRUE(cfg2.metadata_permissions);
    EXPECT_TRUE(cfg2.metadata_labels);
  }

  // Google Drive explicit upload_cutoff=0 and cap at 5 MiB.
  {
    CloudDriveConfig cfg;
    std::string err;
    ASSERT_EQ(parse_cloud_drive_config(
                  R"({"provider":"gdrive","client_id":"c","client_secret":"s","refresh_token":"r","upload_cutoff":0})",
                  &cfg, &err),
              0)
        << err;
    EXPECT_EQ(cfg.upload_cutoff, 0u);
    EXPECT_TRUE(cfg.upload_cutoff_explicit);
    EXPECT_NE(cfg.to_json().find("\"upload_cutoff\": 0"), std::string::npos);

    ASSERT_EQ(parse_cloud_drive_config(
                  R"({"provider":"gdrive","client_id":"c","client_secret":"s","refresh_token":"r","upload_cutoff":99999999})",
                  &cfg, &err),
              0)
        << err;
    EXPECT_EQ(cfg.upload_cutoff, 5ULL * 1024 * 1024);
  }

  // 2. OneDrive: tenant_url + tenant_api_version + link_scope/type/password.
  {
    CloudDriveConfig cfg;
    std::string err;
    ASSERT_EQ(parse_cloud_drive_config(
                  R"({
                    "provider": "onedrive",
                    "client_id": "cid",
                    "refresh_token": "rt",
                    "tenant_url": "https://contoso.sharepoint.com/_api/",
                    "tenant_api_version": "/v2.0/",
                    "link_scope": "organization",
                    "link_type": "edit",
                    "link_password": "pw!",
                    "metadata_permissions": true
                  })",
                  &cfg, &err),
              0)
        << err;
    EXPECT_EQ(cfg.api_base_url, "https://contoso.sharepoint.com/_api/v2.0");
    EXPECT_EQ(cfg.link_scope, "organization");
    EXPECT_EQ(cfg.link_type, "edit");
    EXPECT_EQ(cfg.link_password, "pw!");
    EXPECT_TRUE(cfg.metadata_permissions);
    EXPECT_EQ(cfg.upload_cutoff, 4ULL * 1024 * 1024);

    // Host-only tenant_url without version appends /v1.0.
    CloudDriveConfig cfg_host;
    ASSERT_EQ(parse_cloud_drive_config(
                  R"({"provider":"onedrive","client_id":"c","refresh_token":"r","tenant_url":"https://graph.proxy.local"})",
                  &cfg_host, &err),
              0)
        << err;
    EXPECT_EQ(cfg_host.api_base_url, "https://graph.proxy.local/v1.0");

    // tenant_api_version alone overrides Graph version.
    CloudDriveConfig cfg_beta;
    ASSERT_EQ(parse_cloud_drive_config(
                  R"({"provider":"onedrive","client_id":"c","refresh_token":"r","tenant_api_version":"beta"})",
                  &cfg_beta, &err),
              0)
        << err;
    EXPECT_EQ(cfg_beta.api_base_url, "https://graph.microsoft.com/beta");

    // Invalid link_scope / link_type rejected.
    CloudDriveConfig bad;
    EXPECT_EQ(parse_cloud_drive_config(
                  R"({"provider":"onedrive","client_id":"c","refresh_token":"r","link_scope":"public"})",
                  &bad, &err),
              -EINVAL);
    EXPECT_EQ(parse_cloud_drive_config(
                  R"({"provider":"onedrive","client_id":"c","refresh_token":"r","link_type":"admin"})",
                  &bad, &err),
              -EINVAL);
  }

  // 3. Baidu: upload_slice_timeout_sec + use_dynamic_upload_api.
  {
    CloudDriveConfig cfg;
    std::string err;
    ASSERT_EQ(parse_cloud_drive_config(
                  R"({
                    "provider": "baidu",
                    "client_id": "cid",
                    "client_secret": "csec",
                    "refresh_token": "rt",
                    "upload_slice_timeout_sec": 7200,
                    "use_dynamic_upload_api": false
                  })",
                  &cfg, &err),
              0)
        << err;
    EXPECT_EQ(cfg.upload_slice_timeout_sec, 3600u);
    EXPECT_FALSE(cfg.use_dynamic_upload_api);
    CloudDriveConfig cfg2;
    ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &cfg2, &err), 0) << err;
    EXPECT_EQ(cfg2.upload_slice_timeout_sec, 3600u);
    EXPECT_FALSE(cfg2.use_dynamic_upload_api);
  }
}

TEST(CloudDriveApiTest,
     GoogleDriveImportFormatsCutoffInlineSaEnvAuthMetadataAndLink) {
  // 1. import_formats + allow_import_name_change + upload_cutoff=0 + metadata_* + create_public_link.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.import_formats = "docx,csv,md:document";
    cfg.allow_import_name_change = true;
    cfg.upload_cutoff = 5ULL * 1024 * 1024;
    cfg.upload_cutoff_explicit = true;
    cfg.metadata_owner = true;
    cfg.metadata_permissions = true;
    cfg.metadata_labels = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    std::string last_fields;
    std::string last_multipart_body;
    std::string last_perm_body;
    int get_link_calls = 0;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("fields=") != std::string::npos) {
            last_fields = req.url;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("uploadType=multipart") != std::string::npos) {
            last_multipart_body = req.body;
            resp.status = 200;
            resp.body =
                R"({"id":"doc-imp-1","name":"report","mimeType":"application/vnd.google-apps.document","modifiedTime":"2026-01-01T00:00:00Z","parents":["root"],"webViewLink":"https://docs.google.com/document/d/doc-imp-1/edit"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files/meta-1?fields=") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"meta-1","name":"meta.txt","mimeType":"text/plain","size":"12","modifiedTime":"2026-01-01T00:00:00Z","md5Checksum":"0123456789abcdef0123456789abcdef","parents":["root"],"webViewLink":"https://drive.google.com/file/d/meta-1/view","owners":[{"emailAddress":"alice@example.com","displayName":"Alice"}],"permissions":[{"id":"p1","type":"anyone","role":"reader"},{"id":"p2","type":"user","role":"writer","emailAddress":"bob@example.com"}],"labelInfo":{"labels":[{"id":"lbl-conf","revisionId":"3"}]}})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/files/meta-1/permissions") != std::string::npos) {
            last_perm_body = req.body;
            resp.status = 200;
            resp.body = R"({"id":"anyoneWithLink","type":"anyone","role":"reader"})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/files/nolink-1/permissions") !=
                  std::string::npos) {
            resp.status = 200;
            resp.body = R"({"id":"anyoneWithLink","type":"anyone","role":"reader"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files/nolink-1?fields=webViewLink") !=
                  std::string::npos) {
            get_link_calls++;
            resp.status = 200;
            resp.body =
                R"({"webViewLink":"https://drive.google.com/file/d/nolink-1/view"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto shared = make_cloud_drive_shared(cfg);
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));

    // Upload report.docx -> converted to Google Document with stripped name.
    std::string payload = "hello docx bytes";
    struct iovec iov {
      payload.data(), payload.size()
    };
    IovecUploadSource src(&iov, 1);
    DriveItem imp_out;
    ASSERT_EQ(api->upload_new("root", "report.docx", &src, &imp_out), 0);
    EXPECT_EQ(imp_out.id, "doc-imp-1");
    EXPECT_EQ(imp_out.name, "report");
    EXPECT_TRUE(imp_out.read_only);
    EXPECT_NE(last_multipart_body.find("\"name\":\"report\""),
              std::string::npos);
    EXPECT_NE(
        last_multipart_body.find(
            "\"mimeType\":\"application/vnd.google-apps.document\""),
        std::string::npos);

    // Fetch metadata_* item and verify extended xattrs via CloudDriveStore.
    DriveItem meta_item;
    ASSERT_EQ(api->get_item("meta-1", &meta_item), 0);
    EXPECT_NE(last_fields.find("owners"), std::string::npos);
    EXPECT_NE(last_fields.find("permissions"), std::string::npos);
    EXPECT_NE(last_fields.find("labelInfo"), std::string::npos);
    EXPECT_NE(last_fields.find("webViewLink"), std::string::npos);
    EXPECT_EQ(meta_item.owner, "alice@example.com");
    EXPECT_EQ(meta_item.permissions, "p1:anyone:reader,p2:user:writer:bob@example.com");
    EXPECT_EQ(meta_item.labels, "lbl-conf@3");
    EXPECT_EQ(meta_item.web_url, "https://drive.google.com/file/d/meta-1/view");

    shared->id_cache->put("/", {"root", "/", "", true, 0, {}, ""});
    shared->id_cache->put("/meta.txt", meta_item);
    shared->id_cache->put(
        "/nolink.txt", {"nolink-1", "nolink.txt", "root", false, 5, {}, "v1"});

    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    auto read_xa = [&](const char *path, const char *attr) -> std::string {
      char buf[512];
      int n = store.get_xattr(path, attr, buf, sizeof(buf));
      return n >= 0 ? std::string(buf, static_cast<size_t>(n)) : std::string();
    };
    EXPECT_EQ(read_xa("/meta.txt", "user.clouddrive.owner"),
              "alice@example.com");
    EXPECT_EQ(read_xa("/meta.txt", "user.clouddrive.permissions"),
              "p1:anyone:reader,p2:user:writer:bob@example.com");
    EXPECT_EQ(read_xa("/meta.txt", "user.clouddrive.labels"), "lbl-conf@3");
    EXPECT_EQ(read_xa("/meta.txt", "user.clouddrive.web_url"),
              "https://drive.google.com/file/d/meta-1/view");

    // create_public_link: cached web_url avoids extra GET; missing web_url fetches GET.
    std::string url1, url2;
    ASSERT_EQ(store.create_public_link("/meta.txt", &url1), 0);
    EXPECT_EQ(url1, "https://drive.google.com/file/d/meta-1/view");
    EXPECT_EQ(last_perm_body,
              R"({"role":"reader","type":"anyone","allowFileDiscovery":false})");
    EXPECT_EQ(get_link_calls, 0);

    ASSERT_EQ(store.create_public_link("/nolink.txt", &url2), 0);
    EXPECT_EQ(url2, "https://drive.google.com/file/d/nolink-1/view");
    EXPECT_EQ(get_link_calls, 1);
  }

  // 2. Google Drive upload_cutoff=0 forces uploadType=resumable even for small files,
  //    and combines cleanly with import_formats.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "gd-tok";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.upload_cutoff = 0;
    cfg.upload_cutoff_explicit = true;
    cfg.import_formats = "md:document";
    cfg.allow_import_name_change = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    int resumable_inits = 0;
    int multipart_inits = 0;
    std::string init_body;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("uploadType=multipart") != std::string::npos) {
            multipart_inits++;
            resp.status = 200;
            resp.body =
                R"({"id":"empty-1","name":"empty.bin","mimeType":"application/octet-stream","size":"0","modifiedTime":"2026-01-01T00:00:00Z","parents":["root"]})";
            return 0;
          }
          if (req.url.find("uploadType=resumable") != std::string::npos) {
            resumable_inits++;
            init_body = req.body;
            resp.status = 200;
            resp.headers.push_back(
                {"Location", "https://upload.example/session-cutoff"});
            return 0;
          }
          if (req.method == HttpMethod::kPut &&
              req.url == "https://upload.example/session-cutoff") {
            resp.status = 200;
            resp.body =
                R"({"id":"md-res-1","name":"notes","mimeType":"application/vnd.google-apps.document","modifiedTime":"2026-01-01T00:00:00Z","parents":["root"]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto api = new_google_drive_api(cfg, tokens, std::move(transport));

    std::string md_data = "# Title\nbody";
    struct iovec iov {
      md_data.data(), md_data.size()
    };
    IovecUploadSource src(&iov, 1);
    DriveItem out;
    ASSERT_EQ(api->upload_new("root", "notes.md", &src, &out), 0);
    EXPECT_EQ(resumable_inits, 1);
    EXPECT_EQ(multipart_inits, 0);
    EXPECT_NE(init_body.find("\"name\":\"notes\""), std::string::npos);
    EXPECT_NE(
        init_body.find("\"mimeType\":\"application/vnd.google-apps.document\""),
        std::string::npos);

    // 0-byte file still uses simple multipart upload even with upload_cutoff=0.
    struct iovec empty_iov {
      nullptr, 0
    };
    IovecUploadSource empty_src(&empty_iov, 1);
    DriveItem empty_out;
    ASSERT_EQ(api->upload_new("root", "empty.bin", &empty_src, &empty_out), 0);
    EXPECT_EQ(multipart_inits, 1);
  }

  // 3. Inline service_account_credentials + env_auth (service_account & authorized_user ADC).
  {
    EVP_PKEY *pub = nullptr;
    std::string pem = generate_test_rsa_pem(&pub);
    ASSERT_FALSE(pem.empty());
    ASSERT_NE(pub, nullptr);
    DEFER(EVP_PKEY_free(pub));

    std::string sa_json =
        "{\"type\":\"service_account\",\"client_email\":\"inline-sa@proj.iam.gserviceaccount.com\","
        "\"private_key_id\":\"kid-inline\",\"private_key\":\"" +
        json_escape(pem) +
        "\",\"token_uri\":\"https://oauth2.googleapis.com/token\"}";

    // 3a. Inline service_account_credentials.
    {
      CloudDriveConfig cfg;
      std::string err;
      std::string raw = "{\"provider\":\"gdrive\",\"service_account_credentials\":\"" +
                        json_escape(sa_json) +
                        "\",\"impersonate\":\"user@corp.example\"}";
      ASSERT_EQ(parse_cloud_drive_config(raw, &cfg, &err), 0) << err;
      EXPECT_EQ(cfg.client_id, "inline-sa@proj.iam.gserviceaccount.com");

      std::string captured_body;
      FakeHttpTransport tr(
          [&](const FakeHttpTransport::RecordedRequest &req,
              HttpResponse &resp) -> int {
            captured_body = req.body;
            resp.status = 200;
            resp.body = R"({"access_token":"inline-sa-tok","expires_in":3600})";
            return 0;
          });
      OAuthTokenManager mgr(cfg, "");
      std::string tok;
      uint64_t gen = 0;
      ASSERT_EQ(mgr.get_access_token(&tr, &tok, &gen), 0);
      EXPECT_EQ(tok, "inline-sa-tok");
      EXPECT_NE(captured_body.find("jwt-bearer"), std::string::npos);
      size_t apos = captured_body.find("assertion=");
      ASSERT_NE(apos, std::string::npos);
      std::string jwt = captured_body.substr(apos + 10);
      size_t d1 = jwt.find('.');
      size_t d2 = jwt.find('.', d1 + 1);
      ASSERT_NE(d1, std::string::npos);
      ASSERT_NE(d2, std::string::npos);
      std::string claims = base64url_decode_test(jwt.substr(d1 + 1, d2 - d1 - 1));
      EXPECT_NE(claims.find("inline-sa@proj.iam.gserviceaccount.com"),
                std::string::npos);
      EXPECT_NE(claims.find("user@corp.example"), std::string::npos);
    }

    // 3b. env_auth with GOOGLE_APPLICATION_CREDENTIALS (service_account & authorized_user).
    {
      TempDirGuard dir("cd_adc_env");
      const char *old_env = std::getenv("GOOGLE_APPLICATION_CREDENTIALS");
      std::string saved_env = old_env ? std::string(old_env) : std::string();
      bool had_env = (old_env != nullptr);
      DEFER({
        if (had_env) {
          ::setenv("GOOGLE_APPLICATION_CREDENTIALS", saved_env.c_str(), 1);
        } else {
          ::unsetenv("GOOGLE_APPLICATION_CREDENTIALS");
        }
      });

      // Service account ADC file.
      std::string sa_path = dir.path() + "/adc_sa.json";
      {
        std::ofstream f(sa_path);
        f << sa_json;
      }
      ::setenv("GOOGLE_APPLICATION_CREDENTIALS", sa_path.c_str(), 1);
      CloudDriveConfig cfg_sa;
      std::string err;
      ASSERT_EQ(parse_cloud_drive_config(
                    R"({"provider":"gdrive","env_auth":true})", &cfg_sa, &err),
                0)
          << err;
      FakeHttpTransport tr_sa(
          [&](const FakeHttpTransport::RecordedRequest &req,
              HttpResponse &resp) -> int {
            EXPECT_NE(req.body.find("jwt-bearer"), std::string::npos);
            resp.status = 200;
            resp.body = R"({"access_token":"adc-sa-tok","expires_in":3600})";
            return 0;
          });
      OAuthTokenManager mgr_sa(cfg_sa, "");
      std::string tok;
      uint64_t gen = 0;
      ASSERT_EQ(mgr_sa.get_access_token(&tr_sa, &tok, &gen), 0);
      EXPECT_EQ(tok, "adc-sa-tok");

      // Authorized user ADC file.
      std::string user_path = dir.path() + "/adc_user.json";
      {
        std::ofstream f(user_path);
        f << R"({"type":"authorized_user","client_id":"adc-cid","client_secret":"adc-sec","refresh_token":"adc-rt"})";
      }
      ::setenv("GOOGLE_APPLICATION_CREDENTIALS", user_path.c_str(), 1);
      CloudDriveConfig cfg_u;
      ASSERT_EQ(parse_cloud_drive_config(
                    R"({"provider":"gdrive","env_auth":true})", &cfg_u, &err),
                0)
          << err;
      EXPECT_EQ(cfg_u.client_id, "adc-cid");
      EXPECT_EQ(cfg_u.refresh_token, "adc-rt");
      FakeHttpTransport tr_u(
          [&](const FakeHttpTransport::RecordedRequest &req,
              HttpResponse &resp) -> int {
            EXPECT_NE(req.body.find("grant_type=refresh_token"),
                      std::string::npos);
            EXPECT_NE(req.body.find("refresh_token=adc-rt"), std::string::npos);
            resp.status = 200;
            resp.body = R"({"access_token":"adc-user-tok","expires_in":3600})";
            return 0;
          });
      OAuthTokenManager mgr_u(cfg_u, "");
      ASSERT_EQ(mgr_u.get_access_token(&tr_u, &tok, &gen), 0);
      EXPECT_EQ(tok, "adc-user-tok");
    }
  }
}

TEST(CloudDriveApiTest, OneDriveTenantUrlCreateLinkAndLazyPermissionsXattr) {
  CloudDriveConfig cfg;
  std::string err;
  ASSERT_EQ(parse_cloud_drive_config(
                R"({
                  "provider": "onedrive",
                  "client_id": "cid",
                  "refresh_token": "rt",
                  "access_token": "od-tok",
                  "expiry": "2099-01-01T00:00:00Z",
                  "drive_id": "drv-sp",
                  "tenant_url": "https://contoso.sharepoint.com/_api",
                  "tenant_api_version": "v2.0",
                  "link_scope": "organization",
                  "link_type": "edit",
                  "link_password": "secret-pw",
                  "metadata_permissions": true
                })",
                &cfg, &err),
            0)
      << err;

  int perm_gets = 0;
  std::string create_link_url;
  std::string create_link_body;
  std::string item_get_url;

  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.method == HttpMethod::kGet &&
            req.url.find("/items/od-item-1?$select=") != std::string::npos) {
          item_get_url = req.url;
          resp.status = 200;
          resp.body =
              R"({"id":"od-item-1","name":"spec.docx","size":100,"file":{},"cTag":"ct1","webUrl":"https://contoso.sharepoint.com/spec.docx","parentReference":{"id":"root"}})";
          return 0;
        }
        if (req.method == HttpMethod::kPost &&
            req.url.find("/items/od-item-1/createLink") != std::string::npos) {
          create_link_url = req.url;
          create_link_body = req.body;
          resp.status = 200;
          resp.body =
              R"({"id":"lnk1","link":{"type":"edit","scope":"organization","webUrl":"https://contoso.sharepoint.com/:w:/s/team/EDITLINK"}})";
          return 0;
        }
        if (req.method == HttpMethod::kGet &&
            req.url.find("/items/od-item-1/permissions") != std::string::npos) {
          perm_gets++;
          resp.status = 200;
          resp.body =
              R"({"value":[{"id":"p1","roles":["write"],"grantedToV2":{"user":{"email":"alice@contoso.com"}}},{"id":"p2","roles":["read"],"link":{"scope":"anonymous"}}]})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto shared = make_cloud_drive_shared(cfg);
  auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                              shared->download_urls);

  DriveItem item;
  ASSERT_EQ(api->get_item("od-item-1", &item), 0);
  EXPECT_EQ(item_get_url.compare(
                0, 41, "https://contoso.sharepoint.com/_api/v2.0/"),
            0);
  EXPECT_EQ(item.web_url, "https://contoso.sharepoint.com/spec.docx");

  shared->id_cache->put("/", {"root", "/", "", true, 0, {}, ""});
  shared->id_cache->put("/spec.docx", item);

  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
  std::string link_url;
  ASSERT_EQ(store.create_public_link("/spec.docx", &link_url), 0);
  EXPECT_EQ(create_link_url,
            "https://contoso.sharepoint.com/_api/v2.0/drives/drv-sp/items/od-item-1/createLink");
  EXPECT_EQ(create_link_body,
            R"({"type":"edit","scope":"organization","password":"secret-pw"})");
  EXPECT_EQ(link_url,
            "https://contoso.sharepoint.com/:w:/s/team/EDITLINK");

  // Lazy permissions xattr fetches GET /permissions once and caches result.
  char buf[512];
  int n1 = store.get_xattr("/spec.docx", "user.clouddrive.permissions", buf,
                           sizeof(buf));
  ASSERT_GT(n1, 0);
  EXPECT_EQ(std::string(buf, static_cast<size_t>(n1)),
            "p1:write:alice@contoso.com,p2:read:anonymous");
  EXPECT_EQ(perm_gets, 1);

  int n2 = store.get_xattr("/spec.docx", "user.clouddrive.permissions", buf,
                           sizeof(buf));
  ASSERT_GT(n2, 0);
  EXPECT_EQ(perm_gets, 1);  // cached in IdPathCache

  int nw = store.get_xattr("/spec.docx", "user.clouddrive.web_url", buf,
                           sizeof(buf));
  ASSERT_GT(nw, 0);
  EXPECT_EQ(std::string(buf, static_cast<size_t>(nw)),
            "https://contoso.sharepoint.com/spec.docx");
}


}  // namespace
}  // namespace clouddrive
}  // namespace OssFileSystem

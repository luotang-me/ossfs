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

TEST(CloudDriveMockServerTest, StatfsSetTimesAndCopyFileRangeAllProviders) {
  INIT_PHOTON();
  for (Provider p :
       {Provider::kGoogleDrive, Provider::kOneDrive, Provider::kBaidu}) {
    TempDirGuard staging("cd_p0_slice1");
    MockCloudHttpServer server(p);
    std::string payload(64 * 1024, '\0');
    for (size_t i = 0; i < payload.size(); i++) {
      payload[i] = static_cast<char>('a' + (i % 26));
    }
    if (p == Provider::kBaidu) {
      server.add_node({"/orig.bin", "orig.bin", "/", false, false, payload,
                       "m-orig", "2026-01-01T00:00:00Z", 501});
    } else {
      server.add_node({"id-orig", "orig.bin", "root-id", false, false, payload,
                       "v-orig"});
    }
    uint16_t port = server.start();
    ASSERT_NE(port, 0);

    auto m = mount_cloud_fs(p, port, staging.path());

    // 1. statfs returns real cloud quota (not kMaxFsSize).
    struct statvfs vfs {};
    ASSERT_EQ(m->fs->statfs(&vfs), 0);
    uint64_t total = static_cast<uint64_t>(vfs.f_blocks) * vfs.f_frsize;
    if (p == Provider::kGoogleDrive) {
      EXPECT_EQ(total, 16106127360ULL);
    } else if (p == Provider::kOneDrive) {
      EXPECT_EQ(total, 1099511627776ULL);
    } else {
      EXPECT_EQ(total, 5497558138880ULL);
    }

    // 2. setattr FUSE_SET_ATTR_MTIME succeeds on all 3 (Baidu gracefully
    //    ignores -ENOTSUP while updating inode mtime).
    uint64_t src_nid = 0;
    struct stat src_st {};
    ASSERT_EQ(m->fs->lookup(kMountPointNodeId, "orig.bin", &src_nid, &src_st),
              0);
    struct stat mt_req {};
    mt_req.st_mtim = {1746515289, 0};  // 2025-05-06T07:08:09Z
    ASSERT_EQ(m->fs->setattr(src_nid, &mt_req, FUSE_SET_ATTR_MTIME), 0);
    EXPECT_EQ(mt_req.st_mtim.tv_sec, 1746515289);

    // 3. Whole-file copy_file_range runs server-side copy without overwriting
    //    dst with 0 bytes on release(), and returns 0 on second EOF call.
    void *in_fh = nullptr;
    bool keep = false;
    ASSERT_EQ(m->fs->open(src_nid, O_RDONLY, &in_fh, &keep), 0);

    uint64_t dst_nid = 0;
    struct stat dst_st {};
    void *out_fh = nullptr;
    ASSERT_EQ(m->fs->creat(kMountPointNodeId, "copied.bin",
                           O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0, 0,
                           &dst_nid, &dst_st, &out_fh),
              0);

    // Partial range declines with -EOPNOTSUPP (never -ENOSYS!).
    EXPECT_EQ(m->fs->copy_file_range(src_nid, 0, in_fh, dst_nid, 0, out_fh,
                                     4096, 0),
              -EOPNOTSUPP);
    EXPECT_EQ(server.copy_calls(), 0);

    // Full-file copy triggers server-side copy!
    ssize_t copied = m->fs->copy_file_range(src_nid, 0, in_fh, dst_nid, 0,
                                            out_fh, payload.size() + 4096, 0);
    EXPECT_EQ(copied, static_cast<ssize_t>(payload.size()));
    EXPECT_EQ(server.copy_calls(), 1);
    // Second call at EOF offset returns 0 (matches cp(1) loop).
    EXPECT_EQ(m->fs->copy_file_range(src_nid, payload.size(), in_fh, dst_nid,
                                     payload.size(), out_fh, 65536, 0),
              0);

    ASSERT_EQ(m->fs->release(dst_nid, out_fh), 0);
    ASSERT_EQ(m->fs->release(src_nid, in_fh), 0);

    // Verify copied.bin exists remotely with intact full payload (not 0 bytes).
    ASSERT_EQ(m->fs->getattr(dst_nid, &dst_st), 0);
    EXPECT_EQ(static_cast<size_t>(dst_st.st_size), payload.size());
    EXPECT_EQ(read_fs_file(m->fs.get(), dst_nid, payload.size()), payload);
  }
}

TEST(CloudDriveUtilTest, QuickXorHashOfficialVectors) {
  auto hash_str = [](std::string_view s) {
    QuickXorHasher h;
    h.update(s.data(), s.size());
    return h.final_base64();
  };
  EXPECT_EQ(hash_str(""), "AAAAAAAAAAAAAAAAAAAAAAAAAAA=");
  EXPECT_EQ(hash_str("abc"), "YRDDGAAAAAAAAAAAAwAAAAAAAAA=");
  EXPECT_EQ(hash_str("The quick brown fox jumps over the lazy dog"),
            "bMSlbysmxJL6S75XwfMcQZOpcr4=");

  std::string big(5000, '\0');
  for (size_t i = 0; i < big.size(); i++) {
    big[i] = static_cast<char>((i * 37 + 13) & 0xff);
  }
  EXPECT_EQ(hash_str(big), "m/N+/goCdEK53oSBWNFVAnheYa8=");

  // Streaming chunked updates produce the exact same digest.
  QuickXorHasher streamed;
  for (size_t off = 0; off < big.size(); off += 137) {
    streamed.update(big.data() + off, std::min<size_t>(137, big.size() - off));
  }
  EXPECT_EQ(streamed.final_base64(), "m/N+/goCdEK53oSBWNFVAnheYa8=");
}

TEST(CloudDriveApiTest, HashVerificationAndSameContentUploadDedup) {
  // 1. OneDrive: same QuickXorHash skips PUT; corrupted hash returns -EIO.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.drive_id = "drv-1";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0);
    auto shared = make_cloud_drive_shared(cfg);

    std::string body = "The quick brown fox jumps over the lazy dog";
    const std::string fox_qxh = "bMSlbysmxJL6S75XwfMcQZOpcr4=";
    shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});
    DriveItem existing{"od-fox", "fox.txt", "root-id", false, body.size(),
                       {},       "c:fox1",  0,         fox_qxh};
    shared->id_cache->put("/fox.txt", existing);

    int put_calls = 0;
    bool return_bad_hash = false;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPut) {
            put_calls++;
            std::string h = return_bad_hash
                                ? "ZZZZZZZZZZZZZZZZZZZZZZZZZZZ="
                                : "YRDDGAAAAAAAAAAAAwAAAAAAAAA=";
            resp.status = 200;
            resp.body = R"({"id":"od-fox","name":"fox.txt","size":)" +
                        std::to_string(req.body.size()) +
                        R"(,"cTag":"c:fox2","file":{"hashes":{"quickXorHash":")" +
                        h + R"("}},"parentReference":{"id":"root-id"}})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    // Identical write -> 0 network PUTs!
    struct iovec iov1 {
      const_cast<char *>(body.data()), body.size()
    };
    std::string etag;
    ASSERT_EQ(store.put_object("/fox.txt", &iov1, 1, nullptr, 0644, &etag),
              static_cast<ssize_t>(body.size()));
    EXPECT_EQ(put_calls, 0);
    EXPECT_EQ(etag, "c:fox1");

    // Different write with matching hash succeeds.
    std::string body2 = "abc";
    struct iovec iov2 {
      const_cast<char *>(body2.data()), body2.size()
    };
    ASSERT_EQ(store.put_object("/fox.txt", &iov2, 1, nullptr, 0644, &etag), 3);
    EXPECT_EQ(put_calls, 1);

    // Corrupted hash returned by server -> -EIO!
    return_bad_hash = true;
    std::string body3 = "abcd";
    struct iovec iov3 {
      const_cast<char *>(body3.data()), body3.size()
    };
    EXPECT_EQ(store.put_object("/fox.txt", &iov3, 1), -EIO);
  }

  // 2. Google Drive: same MD5 skips upload; corrupted MD5 returns -EIO.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0);
    auto shared = make_cloud_drive_shared(cfg);

    // MD5("abc") = 900150983cd24fb0d6963f7d28e17f72
    const std::string abc_md5 = "900150983cd24fb0d6963f7d28e17f72";
    shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});
    shared->id_cache->put(
        "/abc.txt",
        DriveItem{"gd-abc", "abc.txt", "root-id", false, 3, {}, abc_md5, 0,
                  abc_md5});

    int patch_calls = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPatch) {
            patch_calls++;
            resp.status = 200;
            // Deliberately wrong 32-hex MD5 to test integrity failure.
            resp.body =
                R"({"id":"gd-abc","name":"abc.txt","mimeType":"application/octet-stream","size":"4","md5Checksum":"00000000000000000000000000000000","parents":["root-id"]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    std::string abc = "abc";
    struct iovec iov1 {
      const_cast<char *>(abc.data()), abc.size()
    };
    ASSERT_EQ(store.put_object("/abc.txt", &iov1, 1), 3);
    EXPECT_EQ(patch_calls, 0);

    std::string abcd = "abcd";
    struct iovec iov2 {
      const_cast<char *>(abcd.data()), abcd.size()
    };
    EXPECT_EQ(store.put_object("/abc.txt", &iov2, 1), -EIO);
    EXPECT_EQ(patch_calls, 1);
  }
}

TEST(CloudDriveApiTest, BaiduLocateUploadRapidFieldsAndBatchFilemetas) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kBaidu;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.api_base_url = "http://mock.bd";
  cfg.upload_base_url = "http://mock-up.bd";
  cfg.upload_chunk_size = 512 * 1024;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;
  auto shared = make_cloud_drive_shared(cfg);
  shared->id_cache->put("/", {"/", "/", "", true, 0, {}, ""});

  int locate_calls = 0;
  int fast_super_calls = 0;
  int filemetas_calls = 0;
  std::string precreate_body;
  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.url.find("method=precreate") != std::string::npos) {
          precreate_body = req.body;
          resp.status = 200;
          resp.body =
              R"({"errno":0,"return_type":1,"uploadid":"up-1","block_list":[0,1]})";
          return 0;
        }
        if (req.url.find("method=locateupload") != std::string::npos) {
          locate_calls++;
          resp.status = 200;
          resp.body =
              R"({"servers":[{"server":"http://c2.pcs.baidu.com"}]})";
          return 0;
        }
        if (req.url.rfind("http://c2.pcs.baidu.com/rest/2.0/pcs/superfile2",
                          0) == 0) {
          fast_super_calls++;
          resp.status = 200;
          resp.body = R"({"errno":0})";
          return 0;
        }
        if (req.url.find("method=create") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"errno":0,"fs_id":777,"path":"/two.bin","size":600000,"mtime":1700000000,"isdir":0,"md5":"deadbeef"})";
          return 0;
        }
        if (req.url.find("method=list") != std::string::npos) {
          resp.status = 200;
          resp.body = R"({"errno":0,"list":[]})";
          return 0;
        }
        if (req.url.find("method=filemetas") != std::string::npos) {
          filemetas_calls++;
          resp.status = 200;
          resp.body =
              R"({"errno":0,"list":[
                {"fs_id":101,"dlink":"http://mock.bd/dl/101"},
                {"fs_id":102,"dlink":"http://mock.bd/dl/102"},
                {"fs_id":103,"dlink":"http://mock.bd/dl/103"}
              ]})";
          return 0;
        }
        if (req.url.rfind("http://mock.bd/dl/", 0) == 0) {
          std::string id_part = req.url.substr(strlen("http://mock.bd/dl/"));
          id_part = id_part.substr(0, id_part.find('?'));
          resp.status = 302;
          resp.headers.push_back(
              {"Location", "http://cdn.bd/" + id_part});
          return 0;
        }
        if (req.url.rfind("http://cdn.bd/", 0) == 0) {
          resp.status = 206;
          resp.body = "DATA";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(transport),
                                 shared->download_urls);
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

  // 1. Upload 600 KiB (> 512 KiB chunk): precreate carries content-md5 &
  //    slice-md5, locateupload routes superfile2 to fast-up.bd.
  std::string data(600000, 'X');
  struct iovec wiov {
    data.data(), data.size()
  };
  ASSERT_EQ(store.put_object("/two.bin", &wiov, 1), 600000);
  EXPECT_NE(precreate_body.find("content-md5="), std::string::npos);
  EXPECT_NE(precreate_body.find("slice-md5="), std::string::npos);
  EXPECT_EQ(locate_calls, 1);
  EXPECT_EQ(fast_super_calls, 2);

  // 2. Reading 3 sibling files in / only invokes 1 batched filemetas RPC!
  shared->id_cache->put("/f1.txt",
                        {"/f1.txt", "f1.txt", "/", false, 4, {}, "v1", 101});
  shared->id_cache->put("/f2.txt",
                        {"/f2.txt", "f2.txt", "/", false, 4, {}, "v2", 102});
  shared->id_cache->put("/f3.txt",
                        {"/f3.txt", "f3.txt", "/", false, 4, {}, "v3", 103});
  for (const char *p : {"/f1.txt", "/f2.txt", "/f3.txt"}) {
    char buf[4] = {};
    struct iovec riov {
      buf, 4
    };
    ASSERT_EQ(store.get_object_range(p, &riov, 1, 0), 4);
    EXPECT_EQ(std::string(buf, 4), "DATA");
  }
  EXPECT_EQ(filemetas_calls, 1);
}

TEST(CloudDriveMockServerTest, BaiduParallelSuperfile2AndBatchFilemetas) {
  INIT_PHOTON();
  TempDirGuard staging("cd_bd_p0_s2");
  MockCloudHttpServer server(Provider::kBaidu);
  for (int i = 0; i < 5; i++) {
    std::string nm = "s" + std::to_string(i) + ".txt";
    server.add_node({"/" + nm, nm, "/", false, false, "body-" + std::to_string(i),
                     "v" + std::to_string(i), "2026-01-01T00:00:00Z",
                     static_cast<uint64_t>(200 + i)});
  }
  uint16_t port = server.start();
  ASSERT_NE(port, 0);

  // 512 KiB slice size -> 2 MiB file triggers 4 parallel Photon slice uploads!
  auto m = mount_cloud_fs(Provider::kBaidu, port, staging.path(), 512 * 1024);

  // 1. Upload 2 MiB file -> locateupload + 4 parallel superfile2 slices.
  std::string big(2 * 1024 * 1024, '\0');
  for (size_t i = 0; i < big.size(); i++) {
    big[i] = static_cast<char>('A' + (i % 26));
  }
  uint64_t bnid = 0;
  struct stat bst {};
  void *bfh = nullptr;
  ASSERT_EQ(m->fs->creat(kMountPointNodeId, "parallel.bin",
                         O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0, 0, &bnid,
                         &bst, &bfh),
            0);
  ASSERT_EQ(m->fs->write(bnid, bfh, big.data(), big.size(), 0),
            static_cast<ssize_t>(big.size()));
  ASSERT_EQ(m->fs->fsync(bnid, bfh, false), 0);
  ASSERT_EQ(m->fs->release(bnid, bfh), 0);
  EXPECT_EQ(server.locateupload_calls(), 1);
  EXPECT_EQ(server.get_node_data("/parallel.bin"), big);

  // 2. List root then read all 5 sibling files -> only 1 batched filemetas!
  auto names = list_fs_dir(m->fs.get(), kMountPointNodeId);
  EXPECT_GE(names.size(), 5u);
  int before_fm = server.filemetas_calls();
  for (int i = 0; i < 5; i++) {
    uint64_t nid = 0;
    struct stat st {};
    std::string nm = "s" + std::to_string(i) + ".txt";
    ASSERT_EQ(m->fs->lookup(kMountPointNodeId, nm, &nid, &st), 0);
    EXPECT_EQ(read_fs_file(m->fs.get(), nid, st.st_size),
              "body-" + std::to_string(i));
  }
  EXPECT_EQ(server.filemetas_calls() - before_fm, 1);
}

TEST(CloudDriveApiTest, BatchDeleteAllThreeProviders) {
  // 1. Baidu: 3 files deleted in 1 filemanager?opera=delete call.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0);
    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", {"/", "/", "", true, 0, {}, ""});
    shared->id_cache->put("/d", {"/d", "d", "/", true, 0, {}, ""});
    shared->id_cache->put("/d/a", {"/d/a", "a", "/d", false, 1, {}, "v1", 1});
    shared->id_cache->put("/d/b", {"/d/b", "b", "/d", false, 1, {}, "v2", 2});
    shared->id_cache->put("/d/c", {"/d/c", "c", "/d", false, 1, {}, "v3", 3});

    int fm_calls = 0;
    std::string last_body;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("opera=delete") != std::string::npos) {
            fm_calls++;
            last_body = req.body;
            resp.status = 200;
            resp.body = R"({"errno":0,"info":[{"errno":0},{"errno":0},{"errno":-9}]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(transport),
                                   shared->download_urls);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.delete_objects_under_dir("/d", {"a", "b", "c"}), 0);
    EXPECT_EQ(fm_calls, 1);
    EXPECT_NE(last_body.find("a"), std::string::npos);
    EXPECT_NE(last_body.find("c"), std::string::npos);
    EXPECT_EQ(shared->id_cache->lookup("/d/a", nullptr),
              IdPathCache::LookupStatus::kNegative);
  }

  // 2. OneDrive: 25 files -> 2 POST /$batch calls (20 + 5) + 429 retry fallback.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.drive_id = "drv-1";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0);
    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});
    shared->id_cache->put("/d", {"dir-id", "d", "root-id", true, 0, {}, ""});
    std::vector<std::string> names;
    std::vector<std::string_view> name_views;
    for (int i = 0; i < 25; i++) {
      names.push_back("f" + std::to_string(i));
      shared->id_cache->put(
          "/d/" + names.back(),
          {"od-" + std::to_string(i), names.back(), "dir-id", false, 1, {}, "v"});
    }
    for (const auto &s : names) name_views.push_back(s);

    int batch_calls = 0;
    int single_fallback_deletes = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPost &&
              req.url.find("/$batch") != std::string::npos) {
            batch_calls++;
            auto doc = parse_json(req.body);
            auto reqs = doc["requests"];
            std::string out = "{\"responses\":[";
            for (size_t i = 0; i < reqs.num_children(); i++) {
              if (i > 0) out += ',';
              // Simulate HTTP 429 on first item of batch #2 to test fallback.
              int st = (batch_calls == 2 && i == 0) ? 429 : 204;
              out += "{\"id\":\"" + json_str(reqs[i]["id"]) + "\",\"status\":" +
                     std::to_string(st) + "}";
            }
            out += "]}";
            resp.status = 200;
            resp.body = std::move(out);
            return 0;
          }
          if (req.method == HttpMethod::kDelete &&
              req.url.find("/items/od-20") != std::string::npos) {
            single_fallback_deletes++;
            resp.status = 204;
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.delete_objects_under_dir("/d", name_views), 0);
    EXPECT_EQ(batch_calls, 2);
    EXPECT_EQ(single_fallback_deletes, 1);
    EXPECT_EQ(shared->id_cache->lookup("/d/f24", nullptr),
              IdPathCache::LookupStatus::kNegative);
  }

  // 3. Google Drive: 3 files -> 1 POST /batch/drive/v3 multipart/mixed + 503
  //    fallback on item #2.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0);
    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});
    shared->id_cache->put("/d", {"dir-id", "d", "root-id", true, 0, {}, ""});
    shared->id_cache->put("/d/x", {"gd-x", "x", "dir-id", false, 1, {}, "v1"});
    shared->id_cache->put("/d/y", {"gd-y", "y", "dir-id", false, 1, {}, "v2"});
    shared->id_cache->put("/d/z", {"gd-z", "z", "dir-id", false, 1, {}, "v3"});

    int batch_calls = 0;
    int single_fallback = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPost &&
              req.url.find("/batch/drive/v3") != std::string::npos) {
            batch_calls++;
            resp.status = 200;
            resp.headers.push_back(
                {"Content-Type", "multipart/mixed; boundary=batch_resp"});
            resp.body =
                "--batch_resp\r\n"
                "Content-Type: application/http\r\n"
                "Content-ID: <response-0>\r\n\r\n"
                "HTTP/1.1 200 OK\r\n\r\n{}\r\n"
                "--batch_resp\r\n"
                "Content-Type: application/http\r\n"
                "Content-ID: <response-1>\r\n\r\n"
                "HTTP/1.1 404 Not Found\r\n\r\n{}\r\n"
                "--batch_resp\r\n"
                "Content-Type: application/http\r\n"
                "Content-ID: <response-2>\r\n\r\n"
                "HTTP/1.1 503 Service Unavailable\r\n\r\n{}\r\n"
                "--batch_resp--\r\n";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/gd-z") != std::string::npos) {
            single_fallback++;
            resp.status = 200;
            resp.body = R"({"id":"gd-z"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.delete_objects_under_dir("/d", {"x", "y", "z"}), 0);
    EXPECT_EQ(batch_calls, 1);
    EXPECT_EQ(single_fallback, 1);
    EXPECT_EQ(shared->id_cache->lookup("/d/z", nullptr),
              IdPathCache::LookupStatus::kNegative);
  }
}

TEST(CloudDriveApiTest, ReadOnlyCloudXattrsAndJournalState) {
  TempDirGuard jtmp("cd_xattr_j");
  CloudDriveConfig cfg;
  cfg.provider = Provider::kBaidu;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.journal_dir = jtmp.path();
  cfg.async_writeback = true;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0);
  auto shared = make_cloud_drive_shared(cfg, "", jtmp.path());
  shared->id_cache->put("/", {"/", "/", "", true, 0, {}, ""});
  DriveItem item{"/doc.bin", "doc.bin", "/", false, 100, {}, "ver-9", 98765,
                 "0123456789abcdef0123456789abcdef"};
  shared->id_cache->put("/doc.bin", item);

  auto transport = std::make_unique<FakeHttpTransport>(
      [](const FakeHttpTransport::RecordedRequest &, HttpResponse &resp) {
        resp.status = 404;
        return 0;
      });
  auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(transport),
                                 shared->download_urls);
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

  auto read_xattr = [&](const std::string &path, const char *name) {
    int sz = store.get_xattr(path, name, nullptr, 0);
    EXPECT_GT(sz, 0) << name;
    if (sz <= 0) return std::string();
    std::string buf(static_cast<size_t>(sz), '\0');
    EXPECT_EQ(store.get_xattr(path, name, buf.data(), buf.size()), sz);
    return buf;
  };

  EXPECT_EQ(read_xattr("/doc.bin", "user.clouddrive.provider"), "baidu");
  EXPECT_EQ(read_xattr("/doc.bin", "user.clouddrive.id"), "/doc.bin");
  EXPECT_EQ(read_xattr("/doc.bin", "user.clouddrive.version"), "ver-9");
  EXPECT_EQ(read_xattr("/doc.bin", "user.clouddrive.hash"),
            "0123456789abcdef0123456789abcdef");
  EXPECT_EQ(read_xattr("/doc.bin", "user.clouddrive.fs_id"), "98765");
  EXPECT_EQ(read_xattr("/doc.bin", "user.clouddrive.journal_state"), "clean");

  // Too-small buffer -> -ERANGE; unknown key -> -ENODATA.
  char tiny[2];
  EXPECT_EQ(store.get_xattr("/doc.bin", "user.clouddrive.id", tiny, 2),
            -ERANGE);
  EXPECT_EQ(store.get_xattr("/doc.bin", "user.clouddrive.nope", tiny, 2),
            -ENODATA);

  int lsz = store.list_xattr("/doc.bin", nullptr, 0);
  ASSERT_GT(lsz, 0);
  EXPECT_EQ(store.list_xattr("/doc.bin", tiny, 2), -ERANGE);
  std::string lbuf(static_cast<size_t>(lsz), '\0');
  ASSERT_EQ(store.list_xattr("/doc.bin", lbuf.data(), lbuf.size()), lsz);
  EXPECT_NE(lbuf.find("user.clouddrive.fs_id"), std::string::npos);

  // Queue an async write -> journal_state becomes retry_pending!
  std::string payload = "async-bytes";
  struct iovec iov {
    payload.data(), payload.size()
  };
  ASSERT_EQ(store.put_object("/pending.bin", &iov, 1),
            static_cast<ssize_t>(payload.size()));
  EXPECT_EQ(read_xattr("/pending.bin", "user.clouddrive.journal_state"),
            "retry_pending");
}

TEST(CloudDriveApiTest, GoogleDocsExportAndShortcuts) {
  auto make_cfg = [](bool export_docs, bool expose_sc) {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.export_google_docs = export_docs;
    cfg.expose_shortcuts = expose_sc;
    std::string err;
    EXPECT_EQ(cfg.finalize(&err), 0) << err;
    return cfg;
  };

  // Config JSON round-trip preserves export_google_docs and expose_shortcuts.
  {
    auto c = make_cfg(true, true);
    CloudDriveConfig reloaded;
    std::string err;
    ASSERT_EQ(parse_cloud_drive_config(c.to_json(), &reloaded, &err), 0) << err;
    EXPECT_TRUE(reloaded.export_google_docs);
    EXPECT_TRUE(reloaded.expose_shortcuts);
  }

  const std::string root_listing = R"({
    "files": [
      {"id":"gdoc-1","name":"Design","mimeType":"application/vnd.google-apps.document","modifiedTime":"2026-01-01T00:00:00Z","version":"7","parents":["root-id"],"trashed":false},
      {"id":"sc-file","name":"link_to_real.txt","mimeType":"application/vnd.google-apps.shortcut","modifiedTime":"2026-01-01T00:00:00Z","parents":["root-id"],"trashed":false,"shortcutDetails":{"targetId":"real-1","targetMimeType":"text/plain"}},
      {"id":"sc-dir","name":"link_to_sub","mimeType":"application/vnd.google-apps.shortcut","modifiedTime":"2026-01-01T00:00:00Z","parents":["root-id"],"trashed":false,"shortcutDetails":{"targetId":"sub-id","targetMimeType":"application/vnd.google-apps.folder"}},
      {"id":"sub-id","name":"sub","mimeType":"application/vnd.google-apps.folder","modifiedTime":"2026-01-01T00:00:00Z","parents":["root-id"],"trashed":false}
    ]
  })";

  // 1. Default (both false): Google Docs & shortcuts remain hidden.
  {
    auto cfg = make_cfg(false, false);
    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &, HttpResponse &resp) {
          resp.status = 200;
          resp.body = root_listing;
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ObjectList entries;
    ASSERT_EQ(store.list_dir("/", entries), 0);
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(entries[0].name(), "sub");
  }

  // 2. Both enabled: export Google Doc (.docx) read-only + resolve shortcuts.
  {
    auto cfg = make_cfg(true, true);
    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});

    const std::string exported_docx = "PK\x03\x04MOCK-DOCX-PAYLOAD-BYTES";
    const std::string real_target_bytes = "TARGET-FILE-BODY";
    int export_calls = 0;
    std::string deleted_id;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files/gdoc-1/export") != std::string::npos) {
            export_calls++;
            resp.status = 200;
            resp.body = exported_docx;
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files/real-1?alt=media") != std::string::npos) {
            resp.status = 206;
            resp.body = real_target_bytes;
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files/real-1?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"real-1","name":"real.txt","mimeType":"text/plain","size":"16","modifiedTime":"2026-01-01T00:00:00Z","md5Checksum":"m-real","parents":["sub-id"],"trashed":false})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?q=") != std::string::npos) {
            if (req.url.find("sub-id") != std::string::npos) {
              resp.status = 200;
              resp.body =
                  R"({"files":[{"id":"real-1","name":"real.txt","mimeType":"text/plain","size":"16","modifiedTime":"2026-01-01T00:00:00Z","md5Checksum":"m-real","parents":["sub-id"],"trashed":false}]})";
              return 0;
            }
            resp.status = 200;
            resp.body = root_listing;
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/sc-file") != std::string::npos) {
            deleted_id = "sc-file";
            resp.status = 200;
            resp.body = R"({"id":"sc-file"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ObjectList entries;
    ASSERT_EQ(store.list_dir("/", entries), 0);
    ASSERT_EQ(entries.size(), 4u);

    // Google Doc stat resolves exact exported size (1 /export call), subsequent
    // range reads reuse export_cache_ (0 extra /export calls), writes -> -EROFS.
    struct stat st {};
    ASSERT_EQ(store.stat("/Design.docx", &st, nullptr), 0);
    EXPECT_EQ(st.st_size, static_cast<off_t>(exported_docx.size()));
    EXPECT_EQ(export_calls, 1);

    std::string got(exported_docx.size(), '\0');
    struct iovec riov {
      got.data(), got.size()
    };
    ASSERT_EQ(store.get_object_range("/Design.docx", &riov, 1, 0),
              static_cast<ssize_t>(exported_docx.size()));
    EXPECT_EQ(got, exported_docx);
    EXPECT_EQ(export_calls, 1);

    std::string ro_try = "nope";
    struct iovec wiov {
      ro_try.data(), ro_try.size()
    };
    EXPECT_EQ(store.put_object("/Design.docx", &wiov, 1), -EROFS);

    char xbuf[256] = {};
    int xn = store.get_xattr("/Design.docx", "user.clouddrive.export_mime",
                             xbuf, sizeof(xbuf));
    ASSERT_GT(xn, 0);
    EXPECT_NE(std::string(xbuf, xn).find("wordprocessingml"), std::string::npos);

    // Shortcut to folder lists target folder's children (/sub -> real.txt).
    ObjectList sub_entries;
    ASSERT_EQ(store.list_dir("/link_to_sub", sub_entries), 0);
    ASSERT_EQ(sub_entries.size(), 1u);
    EXPECT_EQ(sub_entries[0].name(), "real.txt");
    // Also populate /sub/real.txt in id_cache so get_symlink resolves relative!
    ObjectList real_sub;
    ASSERT_EQ(store.list_dir("/sub", real_sub), 0);

    // Shortcut to file resolves size & downloads target bytes.
    struct stat sc_st {};
    ASSERT_EQ(store.stat("/link_to_real.txt", &sc_st, nullptr), 0);
    EXPECT_EQ(sc_st.st_size, 16);
    std::string sc_got(16, '\0');
    struct iovec sc_iov {
      sc_got.data(), sc_got.size()
    };
    ASSERT_EQ(store.get_object_range("/link_to_real.txt", &sc_iov, 1, 0), 16);
    EXPECT_EQ(sc_got, real_target_bytes);

    std::string sym_target;
    ASSERT_EQ(store.get_symlink("/link_to_real.txt", sym_target), 0);
    EXPECT_EQ(sym_target, "sub/real.txt");

    // Deleting shortcut deletes ONLY sc-file (never real-1).
    ASSERT_EQ(store.delete_object("/link_to_real.txt"), 0);
    EXPECT_EQ(deleted_id, "sc-file");
  }
}

TEST(CloudDriveApiTest, TpsTokenBucketPacing) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.drive_id = "drv-1";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.tps_limit = 20;
  cfg.tps_burst = 2;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  CloudDriveConfig reloaded;
  ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &reloaded, &err), 0) << err;
  EXPECT_EQ(reloaded.tps_limit, 20u);
  EXPECT_EQ(reloaded.tps_burst, 2u);

  auto shared = make_cloud_drive_shared(cfg);
  ASSERT_NE(shared->pacer, nullptr);
  int calls = 0;
  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &, HttpResponse &resp) {
        calls++;
        resp.status = 200;
        resp.body =
            R"({"id":"id-1","name":"f.txt","size":10,"cTag":"c:1","file":{},"parentReference":{"id":"root-id"}})";
        return 0;
      });
  auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                              shared->download_urls);
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

  auto t0 = std::chrono::steady_clock::now();
  for (int i = 0; i < 6; i++) {
    DriveItem out;
    ASSERT_EQ(store.api()->get_item("id-1", &out), 0);
  }
  auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
  EXPECT_EQ(calls, 6);
  // Burst of 2 is immediate; remaining 4 at 20 req/s take ~200 ms.
  EXPECT_GE(elapsed_ms, 150);
}

TEST(CloudDriveTransportTest, EndpointSelectorFastestIpAndCooldown) {
  EndpointSelector sel(30ULL * 1000 * 1000);
  std::vector<std::string> ips = {"134.168.223.40", "104.193.89.95"};
  uint64_t now = 100ULL * 1000 * 1000;

  // Explores each unmeasured IP once.
  size_t p0 = sel.select(ips, now);
  EXPECT_EQ(p0, 0u);
  sel.report_success(ips[0], 146000);  // slow 146 ms IP

  size_t p1 = sel.select(ips, now);
  EXPECT_EQ(p1, 1u);
  sel.report_success(ips[1], 10000);  // fast 10 ms IP

  // Consistently prefers the 10 ms IP over the 146 ms IP.
  int fast_picks = 0;
  for (int i = 0; i < 12; i++) {
    if (sel.select(ips, now) == 1u) fast_picks++;
  }
  EXPECT_EQ(fast_picks, 12);

  // Failure on fast IP puts it in cooldown -> routes to healthy IP immediately.
  sel.report_failure(ips[1], now);
  EXPECT_EQ(sel.select(ips, now + 1000), 0u);
  EXPECT_EQ(sel.select(ips, now + 10ULL * 1000 * 1000), 0u);

  // After 30s cooldown expires, fast IP re-enters and wins again.
  EXPECT_EQ(sel.select(ips, now + 31ULL * 1000 * 1000), 1u);
}

TEST(CloudDriveApiTest, ConditionalGetRevalidation304) {
  // 1. OneDrive: expired entry with eTag sends If-None-Match; 304 reuses
  //    cached DriveItem without re-walking parent, and remote rename triggers
  //    fallback walk.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.drive_id = "drv-1";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.file_cache_ttl_sec = 1;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0);
    auto shared = make_cloud_drive_shared(cfg);
    // Replace id_cache with ultra-short 10ms file TTL for fast deterministic test.
    shared->id_cache =
        std::make_shared<IdPathCache>(60ULL * 1000000, 10ULL * 1000);
    shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});

    int child_lookups = 0;
    int cond_304_hits = 0;
    int mode = 0;  // 0=304 unchanged, 1=200 updated size, 2=200 renamed remotely
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find(":/doc.txt:") != std::string::npos) {
            child_lookups++;
            if (mode == 2) {
              resp.status = 404;
              return 0;
            }
            resp.status = 200;
            resp.body =
                R"({"id":"od-1","name":"doc.txt","size":100,"cTag":"c:1","eTag":"\"et-1\"","file":{},"parentReference":{"id":"root-id"}})";
            return 0;
          }
          if (req.url.find("/items/od-1?") != std::string::npos) {
            std::string inm = header_value(req.headers, "If-None-Match");
            if (mode == 0 && inm == "\"et-1\"") {
              cond_304_hits++;
              resp.status = 304;
              return 0;
            }
            if (mode == 1) {
              resp.status = 200;
              resp.body =
                  R"({"id":"od-1","name":"doc.txt","size":250,"cTag":"c:2","eTag":"\"et-2\"","file":{},"parentReference":{"id":"root-id"}})";
              return 0;
            }
            if (mode == 2) {
              resp.status = 200;
              resp.body =
                  R"({"id":"od-1","name":"moved.txt","size":250,"cTag":"c:2","eTag":"\"et-3\"","file":{},"parentReference":{"id":"root-id"}})";
              return 0;
            }
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    struct stat st {};
    ASSERT_EQ(store.stat("/doc.txt", &st, nullptr), 0);
    EXPECT_EQ(st.st_size, 100);
    EXPECT_EQ(child_lookups, 1);

    // Wait for 10ms TTL to expire -> conditional GET gets 304, 0 child_lookups!
    sleep_us(20 * 1000);
    ASSERT_EQ(store.stat("/doc.txt", &st, nullptr), 0);
    EXPECT_EQ(st.st_size, 100);
    EXPECT_EQ(cond_304_hits, 1);
    EXPECT_EQ(child_lookups, 1);

    // Remote modification -> 200 updates cached size to 250.
    mode = 1;
    sleep_us(20 * 1000);
    ASSERT_EQ(store.stat("/doc.txt", &st, nullptr), 0);
    EXPECT_EQ(st.st_size, 250);
    EXPECT_EQ(child_lookups, 1);

    // Remote rename -> detects name mismatch, falls back to child lookup -> -ENOENT!
    mode = 2;
    sleep_us(20 * 1000);
    EXPECT_EQ(store.stat("/doc.txt", &st, nullptr), -ENOENT);
    EXPECT_EQ(child_lookups, 2);
  }

  // 2. Google Drive: captures HTTP ETag header and revalidates with 304.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0);
    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache =
        std::make_shared<IdPathCache>(60ULL * 1000000, 10ULL * 1000);
    shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});

    int gd_304 = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/files/gd-1?") != std::string::npos) {
            if (header_value(req.headers, "If-None-Match") == "\"gd-etag-1\"") {
              gd_304++;
              resp.status = 304;
              return 0;
            }
            resp.status = 200;
            resp.headers.push_back({"ETag", "\"gd-etag-1\""});
            resp.body =
                R"({"id":"gd-1","name":"g.txt","mimeType":"text/plain","size":"55","md5Checksum":"m1","parents":["root-id"]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    DriveItem fetched;
    ASSERT_EQ(store.api()->get_item("gd-1", &fetched), 0);
    EXPECT_EQ(fetched.etag, "\"gd-etag-1\"");
    shared->id_cache->put("/g.txt", fetched);

    sleep_us(20 * 1000);
    struct stat st {};
    ASSERT_EQ(store.stat("/g.txt", &st, nullptr), 0);
    EXPECT_EQ(st.st_size, 55);
    EXPECT_EQ(gd_304, 1);
  }
}

TEST(CloudDriveMockServerTest, PhotonConditionalGet304WithoutLocation) {
  // Regression test: Photon http::Client treats 3xx as redirects when
  // follow_redirects=true and fails with -EINVAL on 304 (no Location header).
  // Verify revalidate_item() over real PhotonHttpTransport handles 304 cleanly.
  INIT_PHOTON();
  MockCloudHttpServer server(Provider::kOneDrive);
  server.add_node({"od-304", "f304.txt", "root-id", false, false, "hello-304",
                   "v304"});
  uint16_t port = server.start();
  ASSERT_NE(port, 0);

  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.refresh_token = "rt";
  cfg.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
  cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port) + "/v1.0";
  cfg.tls_verify = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
  PhotonTransportOptions topts;
  topts.verify_peer = false;
  topts.timeout_us = 5ULL * 1000 * 1000;
  auto transport = std::make_unique<PhotonHttpTransport>(topts);
  auto api = new_onedrive_api(cfg, tokens, std::move(transport));

  DriveItem cached{"od-304", "f304.txt", "root-id", false, 9, {}, "v304"};
  cached.etag = "\"et-v304\"";
  DriveItem out;
  ASSERT_EQ(api->revalidate_item(cached, &out), 0);
  EXPECT_EQ(out.id, "od-304");
  EXPECT_EQ(out.size, 9u);
}

// ============================================================================
// P2 Core Upgrades, Remaining Drive API Features, Deep Performance & Edge Cases
// ============================================================================



TEST(CloudDriveConfigTest, P2EnterpriseRegionsServiceAccountAndChunkCeilings) {
  std::string err;

  // 1. OneDrive national cloud region presets + tenant_id + client_credentials.
  {
    const char *cn_cc = R"({
      "provider": "onedrive",
      "region": "cn",
      "tenant_id": "tenant-cn-1",
      "auth_mode": "client_credentials",
      "client_id": "app-id",
      "client_secret": "app-sec",
      "site_id": "contoso.sharepoint.cn:/sites/ops",
      "expose_remote_items": true,
      "hard_delete": true,
      "no_versions": true,
      "encode_filenames": true,
      "fast_list": true
    })";
    CloudDriveConfig cfg;
    ASSERT_EQ(parse_cloud_drive_config(cn_cc, &cfg, &err), 0) << err;
    EXPECT_EQ(cfg.region, "cn");
    EXPECT_EQ(cfg.token_url,
              "https://login.chinacloudapi.cn/tenant-cn-1/oauth2/v2.0/token");
    EXPECT_EQ(cfg.api_base_url, "https://microsoftgraph.chinacloudapi.cn/v1.0");
    EXPECT_EQ(cfg.scope, "https://microsoftgraph.chinacloudapi.cn/.default");
    EXPECT_TRUE(cfg.expose_remote_items);
    EXPECT_TRUE(cfg.hard_delete);
    EXPECT_TRUE(cfg.no_versions);
    EXPECT_TRUE(cfg.encode_filenames);
    EXPECT_TRUE(cfg.fast_list);

    CloudDriveConfig reloaded;
    ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &reloaded, &err), 0)
        << err;
    EXPECT_EQ(reloaded.region, "cn");
    EXPECT_EQ(reloaded.auth_mode, "client_credentials");
    EXPECT_EQ(reloaded.site_id, "contoso.sharepoint.cn:/sites/ops");
    EXPECT_TRUE(reloaded.hard_delete);
    EXPECT_TRUE(reloaded.no_versions);
    EXPECT_TRUE(reloaded.encode_filenames);
    EXPECT_TRUE(reloaded.fast_list);
  }

  // US Gov & Germany presets; invalid region rejected.
  {
    CloudDriveConfig us;
    us.provider = Provider::kOneDrive;
    us.region = "us";
    us.client_id = "cid";
    us.refresh_token = "rt";
    ASSERT_EQ(us.finalize(&err), 0) << err;
    EXPECT_EQ(us.api_base_url, "https://graph.microsoft.us/v1.0");
    EXPECT_EQ(us.token_url,
              "https://login.microsoftonline.us/common/oauth2/v2.0/token");

    CloudDriveConfig dod;
    dod.provider = Provider::kOneDrive;
    dod.region = "us_dod";
    dod.client_id = "cid";
    dod.refresh_token = "rt";
    ASSERT_EQ(dod.finalize(&err), 0) << err;
    EXPECT_EQ(dod.api_base_url, "https://dod-graph.microsoft.us/v1.0");

    CloudDriveConfig bad_reg;
    bad_reg.provider = Provider::kOneDrive;
    bad_reg.region = "mars";
    bad_reg.client_id = "cid";
    bad_reg.refresh_token = "rt";
    EXPECT_LT(bad_reg.finalize(&err), 0);
  }

  // client_credentials requires drive_id / site_id / user_id.
  {
    CloudDriveConfig bad_cc;
    bad_cc.provider = Provider::kOneDrive;
    bad_cc.auth_mode = "client_credentials";
    bad_cc.tenant_id = "t1";
    bad_cc.client_id = "cid";
    bad_cc.client_secret = "sec";
    EXPECT_LT(bad_cc.finalize(&err), 0);
  }

  // 2. Google Drive chunk ceiling decoupled to 256 MiB (256 KiB aligned),
  //    OneDrive stays capped at 60 MiB.
  {
    CloudDriveConfig gd;
    gd.provider = Provider::kGoogleDrive;
    gd.client_id = "cid";
    gd.client_secret = "sec";
    gd.refresh_token = "rt";
    gd.upload_chunk_size = 128ULL * 1024 * 1024 + 100;
    gd.team_drive_id = "0ADriveId";
    gd.acknowledge_abuse = true;
    gd.stop_on_upload_limit = true;
    gd.export_formats = "document:pdf,spreadsheet:csv";
    ASSERT_EQ(gd.finalize(&err), 0) << err;
    EXPECT_EQ(gd.upload_chunk_size, 128ULL * 1024 * 1024);

    gd.upload_chunk_size = 512ULL * 1024 * 1024;
    ASSERT_EQ(gd.finalize(&err), 0) << err;
    EXPECT_EQ(gd.upload_chunk_size, 256ULL * 1024 * 1024);

    CloudDriveConfig od;
    od.provider = Provider::kOneDrive;
    od.client_id = "cid";
    od.refresh_token = "rt";
    od.upload_chunk_size = 128ULL * 1024 * 1024;
    od.upload_cutoff = 100ULL * 1024 * 1024;
    ASSERT_EQ(od.finalize(&err), 0) << err;
    // Aligned down to 320 KiB multiple: floor(128 MiB / 320 KiB) * 320 KiB.
    EXPECT_EQ(od.upload_chunk_size, 409ULL * 320 * 1024);
    EXPECT_EQ(od.upload_cutoff, 100ULL * 1024 * 1024);

    od.upload_chunk_size = 300ULL * 1024 * 1024;
    od.upload_cutoff = 300ULL * 1024 * 1024;
    ASSERT_EQ(od.finalize(&err), 0) << err;
    EXPECT_EQ(od.upload_chunk_size, 250ULL * 1024 * 1024);
    EXPECT_EQ(od.upload_cutoff, 250ULL * 1024 * 1024);

    // shared_with_me & trashed_only are mutually exclusive.
    gd.shared_with_me = true;
    gd.trashed_only = true;
    EXPECT_LT(gd.finalize(&err), 0);
  }

  // 3. Baidu non-explicit chunk size survives to_json() without locking out
  //    VIP/SVIP uinfo auto-scaling.
  {
    const char *bd = R"({
      "provider": "baidu",
      "client_id": "ak",
      "client_secret": "sk",
      "refresh_token": "rt"
    })";
    CloudDriveConfig cfg;
    ASSERT_EQ(parse_cloud_drive_config(bd, &cfg, &err), 0) << err;
    EXPECT_FALSE(cfg.upload_chunk_size_explicit);
    CloudDriveConfig reloaded;
    ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &reloaded, &err), 0)
        << err;
    EXPECT_FALSE(reloaded.upload_chunk_size_explicit);
  }
}

TEST(CloudDriveOAuthTest,
     GoogleServiceAccountRs256JwtAndOneDriveClientCredentials) {
  TempDirGuard dir("cd_sa_jwt_test");
  EVP_PKEY *pkey = nullptr;
  std::string pem = generate_test_rsa_pem(&pkey);
  ASSERT_FALSE(pem.empty());
  ASSERT_NE(pkey, nullptr);

  std::string sa_path = dir.path() + "/sa.json";
  {
    std::ofstream ofs(sa_path);
    ofs << "{\n"
        << "  \"type\": \"service_account\",\n"
        << "  \"private_key_id\": \"kid-test-42\",\n"
        << "  \"private_key\": \"" << json_escape(pem) << "\",\n"
        << "  \"client_email\": \"bot@proj.iam.gserviceaccount.com\",\n"
        << "  \"token_uri\": \"https://oauth2.mock.local/token\"\n"
        << "}\n";
  }

  // 1. Google Drive Service Account RS256 JWT + Domain-Wide Delegation.
  {
    std::string cfg_json =
        "{\"provider\":\"gdrive\",\"service_account_file\":\"" +
        json_escape(sa_path) +
        "\",\"impersonate\":\"alice@corp.example\"}";
    CloudDriveConfig cfg;
    std::string err;
    ASSERT_EQ(parse_cloud_drive_config(cfg_json, &cfg, &err), 0) << err;
    EXPECT_EQ(cfg.token_url, "https://oauth2.mock.local/token");
    EXPECT_EQ(cfg.client_id, "bot@proj.iam.gserviceaccount.com");

    std::string captured_body;
    FakeHttpTransport transport(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          captured_body = req.body;
          resp.status = 200;
          resp.body = R"({"access_token":"sa-at-1","expires_in":3600})";
          return 0;
        });

    OAuthTokenManager mgr(cfg, "");
    std::string tok;
    uint64_t gen = 0;
    ASSERT_EQ(mgr.get_access_token(&transport, &tok, &gen), 0);
    EXPECT_EQ(tok, "sa-at-1");
    EXPECT_NE(captured_body.find(
                  "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-"
                  "bearer"),
              std::string::npos);

    size_t apos = captured_body.find("assertion=");
    ASSERT_NE(apos, std::string::npos);
    std::string jwt = captured_body.substr(apos + strlen("assertion="));
    size_t d1 = jwt.find('.');
    size_t d2 = jwt.find('.', d1 + 1);
    ASSERT_NE(d1, std::string::npos);
    ASSERT_NE(d2, std::string::npos);

    std::string hdr_json = base64url_decode_test(jwt.substr(0, d1));
    std::string clm_json = base64url_decode_test(jwt.substr(d1 + 1, d2 - d1 - 1));
    std::string sig_bytes = base64url_decode_test(jwt.substr(d2 + 1));
    auto hdoc = parse_json(hdr_json);
    auto cdoc = parse_json(clm_json);
    ASSERT_TRUE(hdoc && cdoc);
    EXPECT_EQ(json_str(hdoc["alg"]), "RS256");
    EXPECT_EQ(json_str(hdoc["kid"]), "kid-test-42");
    EXPECT_EQ(json_str(cdoc["iss"]), "bot@proj.iam.gserviceaccount.com");
    EXPECT_EQ(json_str(cdoc["sub"]), "alice@corp.example");
    EXPECT_EQ(json_str(cdoc["aud"]), "https://oauth2.mock.local/token");

    // Cryptographically verify RS256 signature with the generated RSA keypair.
    std::string signing_input = jwt.substr(0, d2);
    EVP_MD_CTX *vctx = EVP_MD_CTX_new();
    ASSERT_NE(vctx, nullptr);
    ASSERT_EQ(EVP_DigestVerifyInit(vctx, nullptr, EVP_sha256(), nullptr, pkey),
              1);
    ASSERT_EQ(
        EVP_DigestVerifyUpdate(vctx, signing_input.data(), signing_input.size()),
        1);
    EXPECT_EQ(EVP_DigestVerifyFinal(
                  vctx, reinterpret_cast<const unsigned char *>(sig_bytes.data()),
                  sig_bytes.size()),
              1);
    EVP_MD_CTX_free(vctx);
  }
  EVP_PKEY_free(pkey);

  // 2. OneDrive client_credentials flow (China 21Vianet region).
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.region = "cn";
    cfg.tenant_id = "t-cn";
    cfg.auth_mode = "client_credentials";
    cfg.client_id = "od-app";
    cfg.client_secret = "od-sec";
    cfg.user_id = "bob@contoso.partner.onmschina.cn";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    std::string captured_url, captured_body;
    FakeHttpTransport transport(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          captured_url = req.url;
          captured_body = req.body;
          resp.status = 200;
          resp.body = R"({"access_token":"cc-at-1","expires_in":3600})";
          return 0;
        });

    OAuthTokenManager mgr(cfg, "");
    std::string tok;
    uint64_t gen = 0;
    ASSERT_EQ(mgr.get_access_token(&transport, &tok, &gen), 0);
    EXPECT_EQ(tok, "cc-at-1");
    EXPECT_EQ(captured_url,
              "https://login.chinacloudapi.cn/t-cn/oauth2/v2.0/token");
    EXPECT_NE(captured_body.find("grant_type=client_credentials"),
              std::string::npos);
    EXPECT_NE(captured_body.find("client_id=od-app"), std::string::npos);
    EXPECT_NE(captured_body.find("client_secret=od-sec"), std::string::npos);
    EXPECT_NE(captured_body.find(
                  "scope=https%3A%2F%2Fmicrosoftgraph.chinacloudapi.cn%2F.default"),
              std::string::npos);
  }
}

TEST(CloudDriveUtilTest, OneDriveFilenameCodecAndProgressiveCacheEviction) {
  // 1. Reversible OneDrive/SharePoint filename encoding round-trip.
  const std::vector<std::string> samples = {
      "normal_file-1.2.tar.gz",
      "report:2026*draft?.txt",
      "quote\"and<angle>|pipe\\slash",
      " leading_and_trailing ",
      "trailing_dot.",
      "~$office_lock.docx",
      "CON",
      "prn",
      "Aux.txt",
      "NUL",
      "COM1",
      "lpt9.log",
      "desktop.ini",
      "CON.",
  };
  for (const auto &orig : samples) {
    std::string enc = encode_onedrive_name(orig);
    if (orig == "normal_file-1.2.tar.gz") {
      EXPECT_EQ(enc, orig);
    } else {
      EXPECT_NE(enc, orig) << "should have encoded: " << orig;
      EXPECT_EQ(enc.find_first_of(":*?\"<>|\\"), std::string::npos)
          << "encoded name still has illegal char: " << enc;
      EXPECT_NE(enc.front(), ' ');
      EXPECT_NE(enc.back(), ' ');
      EXPECT_NE(enc.back(), '.');
    }
    EXPECT_EQ(decode_onedrive_name(enc), orig) << "round-trip failed: " << orig;
  }

  // 2. Progressive eviction in DownloadUrlCache (evicts oldest ~20%, not clear).
  {
    DownloadUrlCache cache(60ULL * 1000000, 10);
    for (int i = 0; i < 10; i++) {
      cache.put("id-" + std::to_string(i), "v1", "http://u/" + std::to_string(i),
                static_cast<uint64_t>(i + 1) * 1000000ULL);
    }
    EXPECT_EQ(cache.size(), 10u);
    cache.put("id-10", "v1", "http://u/10", 11000000ULL);
    // Evicted 2 oldest (20% of 10), then inserted id-10 -> 9 entries survive!
    EXPECT_EQ(cache.size(), 9u);
    std::string url;
    EXPECT_FALSE(cache.get("id-0", "v1", &url));
    EXPECT_FALSE(cache.get("id-1", "v1", &url));
    EXPECT_TRUE(cache.get("id-9", "v1", &url));
    EXPECT_TRUE(cache.get("id-10", "v1", &url));
  }

  // 3. Progressive eviction in IdPathCache (preserves "/" and ~80% entries).
  {
    IdPathCache cache(60ULL * 1000000, 60ULL * 1000000, 10);
    cache.put("/", {"root", "/", "", true, 0, {}, ""});
    for (int i = 0; i < 9; i++) {
      cache.put("/f" + std::to_string(i),
                {"id-" + std::to_string(i), "f" + std::to_string(i), "root",
                 false, 10, {}, "v1"});
    }
    EXPECT_EQ(cache.size(), 10u);
    cache.put("/f9", {"id-9", "f9", "root", false, 10, {}, "v1"});
    EXPECT_GE(cache.size(), 8u);
    EXPECT_LE(cache.size(), 10u);
    DriveItem root;
    EXPECT_TRUE(cache.get("/", &root));
    DriveItem f9;
    EXPECT_TRUE(cache.get("/f9", &f9));
  }

  // 4. CDMC v4 snapshot round-trips read_only, remote_drive_id, local_content_md5.
  {
    TempDirGuard dir("cd_cdmc_v4");
    std::string snap = dir.path() + "/meta.bin";
    IdPathCache c1(60ULL * 1000000, 60ULL * 1000000);
    DriveItem it;
    it.id = "item-v4";
    it.name = "shared.bin";
    it.parent_id = "root";
    it.size = 12345;
    it.version = "v4";
    it.content_hash = "obfuscated-hash";
    it.etag = "\"et-4\"";
    it.remote_drive_id = "drv-remote-9";
    it.read_only = true;
    it.local_content_md5 = "0123456789abcdef0123456789abcdef";
    it.export_mime = "application/pdf";
    it.shortcut_target_id = "tgt-4";
    c1.put("/shared.bin", it);
    ASSERT_EQ(c1.save_snapshot(snap, Provider::kBaidu, "scope-v4", "tok-4"), 0);

    IdPathCache c2(60ULL * 1000000, 60ULL * 1000000);
    std::string tok;
    ASSERT_EQ(c2.load_snapshot(snap, Provider::kBaidu, "scope-v4", 3600, true,
                               &tok),
              1);
    EXPECT_EQ(tok, "tok-4");
    DriveItem loaded;
    ASSERT_TRUE(c2.get("/shared.bin", &loaded));
    EXPECT_TRUE(loaded.read_only);
    EXPECT_EQ(loaded.remote_drive_id, "drv-remote-9");
    EXPECT_EQ(loaded.local_content_md5, "0123456789abcdef0123456789abcdef");
    EXPECT_EQ(loaded.export_mime, "application/pdf");
    EXPECT_EQ(loaded.shortcut_target_id, "tgt-4");
  }
}

TEST(CloudDriveJournalTest, ZeroCopyFdHandoffAndSmallFileAntiStarvation) {
  TempDirGuard dir("cd_journal_p2");
  UploadJournal j(dir.path() + "/journal", Provider::kOneDrive);
  ASSERT_EQ(j.init(), 0);

  // 1. Zero-copy FdUploadSource (both full file offset 0 and partial slice).
  std::string src_path = dir.path() + "/source.bin";
  std::string payload(512 * 1024, '\0');
  for (size_t i = 0; i < payload.size(); i++) {
    payload[i] = static_cast<char>((i * 31 + 7) & 0xff);
  }
  {
    std::ofstream ofs(src_path, std::ios::binary);
    ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
  }
  int fd = ::open(src_path.c_str(), O_RDONLY | O_CLOEXEC);
  ASSERT_GE(fd, 0);
  {
    FdUploadSource full_src(fd, 0, payload.size());
    EXPECT_EQ(full_src.raw_fd(), fd);
    EXPECT_EQ(full_src.raw_offset(), 0);
    UploadJournalEntry e1;
    ASSERT_EQ(j.begin_upload("/full.bin", "", "root", "full.bin", "", &full_src,
                             &e1),
              0);
    std::string expected_sha;
    ASSERT_EQ(compute_fd_sha256(fd, payload.size(), &expected_sha), 0);
    EXPECT_EQ(e1.content_sha256, expected_sha);

    std::ifstream ifs(j.data_path(e1.entry_id), std::ios::binary);
    std::string copied((std::istreambuf_iterator<char>(ifs)),
                       std::istreambuf_iterator<char>());
    EXPECT_EQ(copied, payload);
    j.complete(e1.entry_id);

    // Partial slice (offset 4096, len 65536) via copy_file_range.
    FdUploadSource slice_src(fd, 4096, 65536);
    UploadJournalEntry e2;
    ASSERT_EQ(j.begin_upload("/slice.bin", "", "root", "slice.bin", "",
                             &slice_src, &e2),
              0);
    std::ifstream ifs2(j.data_path(e2.entry_id), std::ios::binary);
    std::string slice_copied((std::istreambuf_iterator<char>(ifs2)),
                             std::istreambuf_iterator<char>());
    EXPECT_EQ(slice_copied, payload.substr(4096, 65536));
    j.complete(e2.entry_id);
  }
  ::close(fd);

  // 2. Small-file anti-starvation in claim_one_due_entry_fair().
  VirtualZeroUploadSource large1(UploadJournal::kSmallFileThresholdBytes + 1024);
  VirtualZeroUploadSource large2(UploadJournal::kSmallFileThresholdBytes + 2048);
  std::string small_data(4096, 'S');
  struct iovec siov {
    small_data.data(), small_data.size()
  };
  IovecUploadSource small_src(&siov, 1);

  UploadJournalEntry el1, el2, es;
  ASSERT_EQ(j.enqueue_async_upload("/large1.bin", "", "root", "large1.bin", "",
                                   &large1, &el1),
            0);
  ASSERT_EQ(j.enqueue_async_upload("/large2.bin", "", "root", "large2.bin", "",
                                   &large2, &el2),
            0);
  ASSERT_EQ(j.enqueue_async_upload("/small.txt", "", "root", "small.txt", "",
                                   &small_src, &es),
            0);

  // With 2 workers: worker 1 claims oldest entry (/large1.bin).
  UploadJournalEntry c1;
  ASSERT_TRUE(j.claim_one_due_entry_fair(&c1, 2));
  EXPECT_EQ(c1.path, "/large1.bin");

  // Worker 2 MUST prioritize /small.txt over /large2.bin (reserved small lane)!
  UploadJournalEntry c2;
  ASSERT_TRUE(j.claim_one_due_entry_fair(&c2, 2));
  EXPECT_EQ(c2.path, "/small.txt");
  j.complete(c2.entry_id);

  // While /large1.bin is still in flight with 2 workers, /large2.bin is held
  // back so 1 slot stays immediately open for incoming small files.
  UploadJournalEntry c3;
  EXPECT_FALSE(j.claim_one_due_entry_fair(&c3, 2));

  // Once /large1.bin completes, /large2.bin is claimed immediately.
  j.complete(c1.entry_id);
  ASSERT_TRUE(j.claim_one_due_entry_fair(&c3, 2));
  EXPECT_EQ(c3.path, "/large2.bin");
  j.complete(c3.entry_id);
}

TEST(CloudDriveApiTest, BaiduP2VipUinfo1024LimitAsyncTaskAndMultiSliceDedup) {
  // 1. SVIP uinfo auto-scales slice size to 32 MiB (5 MiB uploads in 1 slice),
  //    and multi-slice (>4 MiB) obfuscated md5 still skips redundant overwrite
  //    via local_content_md5!
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "ak";
    cfg.client_secret = "sk";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.upload_chunk_size = 4ULL * 1024 * 1024;
    cfg.upload_chunk_size_explicit = false;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", {"/", "/", "", true, 0, {}, ""});

    int uinfo_calls = 0;
    int precreate_calls = 0;
    int superfile_calls = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("method=uinfo") != std::string::npos) {
            uinfo_calls++;
            resp.status = 200;
            resp.body = R"({"errno":0,"vip_type":2})";
            return 0;
          }
          if (req.url.find("method=list") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"errno":0,"list":[]})";
            return 0;
          }
          if (req.url.find("method=precreate") != std::string::npos) {
            precreate_calls++;
            resp.status = 200;
            resp.body = R"({"errno":0,"return_type":1,"uploadid":"up-svip","block_list":[0]})";
            return 0;
          }
          if (req.url.find("method=locateupload") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"servers":[{"server":"https://d.pcs.baidu.com"}]})";
            return 0;
          }
          if (req.url.find("/superfile2") != std::string::npos) {
            superfile_calls++;
            resp.status = 200;
            resp.body = R"({"errno":0})";
            return 0;
          }
          if (req.url.find("method=create") != std::string::npos) {
            resp.status = 200;
            // Obfuscated non-hex Baidu multi-slice md5 (contains 't' at idx 9).
            resp.body =
                R"({"errno":0,"fs_id":5001,"path":"/five_mb.bin","size":5242880,"mtime":1767225600,"isdir":0,"md5":"566e1250at5b3fb8ddabbbc0b082d328"})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(transport),
                                   shared->download_urls);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    std::string five_mb(5ULL * 1024 * 1024, 'B');
    struct iovec iov {
      five_mb.data(), five_mb.size()
    };
    ASSERT_EQ(store.put_object("/five_mb.bin", &iov, 1),
              static_cast<ssize_t>(five_mb.size()));
    EXPECT_EQ(uinfo_calls, 1);
    EXPECT_EQ(precreate_calls, 1);
    EXPECT_EQ(superfile_calls, 1);  // 32 MiB SVIP slice -> 1 single slice!

    // Overwriting with identical 5 MiB content skips upload via
    // local_content_md5 even though remote md5 is obfuscated non-hex!
    ASSERT_EQ(store.put_object("/five_mb.bin", &iov, 1),
              static_cast<ssize_t>(five_mb.size()));
    EXPECT_EQ(precreate_calls, 1);
    EXPECT_EQ(superfile_calls, 1);

    // Changing 1 byte invalidates dedup and uploads cleanly.
    five_mb[0] = 'C';
    ASSERT_EQ(store.put_object("/five_mb.bin", &iov, 1),
              static_cast<ssize_t>(five_mb.size()));
    EXPECT_EQ(precreate_calls, 2);
    EXPECT_EQ(uinfo_calls, 1);  // uinfo cached after first probe!
  }

  // 2. Upfront 2048-slice hard limit returns -EFBIG with 0 HTTP calls.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "ak";
    cfg.client_secret = "sk";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.upload_chunk_size = 4ULL * 1024 * 1024;
    cfg.upload_chunk_size_explicit = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0);

    int http_calls = 0;
    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &, HttpResponse &resp) {
          http_calls++;
          resp.status = 200;
          return 0;
        });
    auto api = new_baidu_drive_api(cfg, tokens, std::move(transport));
    VirtualZeroUploadSource huge(2049ULL * 4ULL * 1024 * 1024);
    DriveItem out;
    EXPECT_EQ(api->upload_new("/", "too_big.bin", &huge, &out), -EFBIG);
    EXPECT_EQ(http_calls, 0);
  }

  // 3. filemanager async=2 + taskid polling via /share/taskquery.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kBaidu;
    cfg.client_id = "ak";
    cfg.client_secret = "sk";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0);

    int task_polls = 0;
    bool saw_async2 = false;
    bool used_share_taskquery = false;
    auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("method=filemanager") != std::string::npos) {
            if (req.body.find("async=2") != std::string::npos) saw_async2 = true;
            resp.status = 200;
            resp.body = R"({"errno":0,"taskid":998877})";
            return 0;
          }
          if (req.url.find("/share/taskquery") != std::string::npos) {
            used_share_taskquery = true;
            task_polls++;
            resp.status = 200;
            resp.body = (task_polls < 2)
                            ? R"({"errno":0,"status":"running"})"
                            : R"({"errno":0,"status":"success","task_errno":0})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_baidu_drive_api(cfg, tokens, std::move(transport));
    static_cast<CloudApiBase *>(api.get())->set_retry_policy({4, 1000, 5000});

    std::vector<DriveItem> batch = {
        {"/a.txt", "a.txt", "/", false, 1, {}, "v1", 1},
        {"/b.txt", "b.txt", "/", false, 1, {}, "v2", 2},
    };
    ASSERT_EQ(api->remove_batch(batch), 0);
    EXPECT_TRUE(saw_async2);
    EXPECT_TRUE(used_share_taskquery);
    EXPECT_EQ(task_polls, 2);
  }
}

TEST(CloudDriveApiTest, OneDriveP2AndEnterpriseFeaturesAndEdgeCases) {
  // 1. SharePoint site_id + HTTP 423 retry + scoped delta fallback +
  //    remoteItem cross-drive routing + hard_delete + no_versions +
  //    encode_filenames + 0-byte POST /children fallback + post-mkdir 404 retry
  //    + inline fileSystemInfo in createUploadSession.
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.site_id = "contoso.sharepoint.com:/sites/eng";
  cfg.root_folder_id = "sub-root";
  cfg.expose_remote_items = true;
  cfg.hard_delete = true;
  cfg.no_versions = true;
  cfg.encode_filenames = true;
  cfg.upload_chunk_size = 1280 * 1024;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);
  int locked_423_attempts = 0;
  int post_mkdir_404s = 0;
  bool saw_site_lookup = false;
  bool saw_scoped_delta = false;
  bool saw_root_delta_fallback = false;
  bool saw_permanent_delete = false;
  bool saw_version_delete = false;
  bool saw_empty_children_fallback = false;
  bool saw_encoded_upload = false;
  bool saw_remote_drive_download = false;
  bool saw_session_fsinfo = false;

  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.url.find("/sites/contoso.sharepoint.com:/sites/eng:/drive") !=
            std::string::npos) {
          saw_site_lookup = true;
          resp.status = 200;
          resp.body = R"({"id":"sp-drv-1"})";
          return 0;
        }
        if (req.url.find("/items/sub-root/delta?token=latest") !=
            std::string::npos) {
          saw_scoped_delta = true;
          resp.status = 400;
          resp.body = R"({"error":{"code":"invalidRequest"}})";
          return 0;
        }
        if (req.url.find("/drives/sp-drv-1/root/delta?token=latest") !=
            std::string::npos) {
          saw_root_delta_fallback = true;
          resp.status = 200;
          resp.body = R"({"@odata.deltaLink":"https://graph.microsoft.com/v1.0/drives/sp-drv-1/root/delta?token=t1"})";
          return 0;
        }
        // 423 Locked retry on get_item("locked-id").
        if (req.url.find("/items/locked-id?") != std::string::npos) {
          locked_423_attempts++;
          if (locked_423_attempts < 3) {
            resp.status = 423;
            resp.body = R"({"error":{"code":"resourceLocked"}})";
            return 0;
          }
          resp.status = 200;
          resp.body =
              R"({"id":"locked-id","name":"ok.txt","size":3,"file":{},"cTag":"v1","parentReference":{"id":"sub-root"}})";
          return 0;
        }
        // remoteItem listing & cross-drive download.
        if (req.url.find("/items/sub-root/children") != std::string::npos &&
            req.method == HttpMethod::kGet) {
          resp.status = 200;
          resp.body =
              R"({"value":[{"id":"local-ptr","name":"SharedDir","parentReference":{"id":"sub-root"},"remoteItem":{"id":"rem-folder-1","name":"SharedDir","folder":{},"parentReference":{"driveId":"rem-drv-99"}}}]})";
          return 0;
        }
        if (req.url.find("/drives/rem-drv-99/items/rem-folder-1/children") !=
            std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"value":[{"id":"rem-file-1","name":"hello.txt","size":5,"file":{},"cTag":"rv1","parentReference":{"id":"rem-folder-1","driveId":"rem-drv-99"}}]})";
          return 0;
        }
        if (req.url.find("/drives/rem-drv-99/items/rem-file-1/content") !=
            std::string::npos) {
          saw_remote_drive_download = true;
          resp.status = 206;
          resp.body = "HELLO";
          return 0;
        }
        // Post-mkdir 404 retry + SharePoint 0-byte POST /children fallback.
        if (req.url.find("/items/sub-root/children") != std::string::npos &&
            req.method == HttpMethod::kPost) {
          resp.status = 201;
          resp.body =
              R"({"id":"fresh-dir","name":"newdir","folder":{},"parentReference":{"id":"sub-root"}})";
          return 0;
        }
        if (req.url.find("/items/fresh-dir:/empty.txt:/content") !=
            std::string::npos) {
          if (post_mkdir_404s == 0) {
            post_mkdir_404s++;
            resp.status = 404;
            return 0;
          }
          // Trigger SharePoint 0-byte PUT 400 fallback!
          resp.status = 400;
          resp.body = R"({"error":{"code":"invalidRequest"}})";
          return 0;
        }
        if (req.url.find("/items/fresh-dir/children") != std::string::npos &&
            req.method == HttpMethod::kPost &&
            req.body.find("\"file\":{}") != std::string::npos) {
          saw_empty_children_fallback = true;
          resp.status = 201;
          resp.body =
              R"({"id":"empty-id","name":"empty.txt","size":0,"file":{},"cTag":"ev1","parentReference":{"id":"fresh-dir"}})";
          return 0;
        }
        // Encoded filename upload ("a:b?.txt" -> fullwidth UTF-8 on wire).
        if (req.url.find("/items/sub-root:/") != std::string::npos &&
            req.url.find("/content") != std::string::npos &&
            req.method == HttpMethod::kPut) {
          std::string enc = encode_onedrive_name("a:b?.txt");
          if (req.url.find(url_encode(enc)) != std::string::npos) {
            saw_encoded_upload = true;
          }
          resp.status = 201;
          resp.body = "{\"id\":\"enc-id\",\"name\":\"" + json_escape(enc) +
                      "\",\"size\":3,\"file\":{},\"cTag\":\"ec1\","
                      "\"parentReference\":{\"id\":\"sub-root\"}}";
          return 0;
        }
        // no_versions prune on replace + inline fileSystemInfo in session.
        if (req.url.find("/items/enc-id/createUploadSession") !=
            std::string::npos) {
          if (req.body.find("fileSystemInfo") != std::string::npos &&
              req.body.find("lastModifiedDateTime") != std::string::npos) {
            saw_session_fsinfo = true;
          }
          resp.status = 200;
          resp.body = R"({"uploadUrl":"https://up.sp/s1"})";
          return 0;
        }
        if (req.url == "https://up.sp/s1" && req.method == HttpMethod::kPut) {
          resp.status = 200;
          resp.body =
              R"({"id":"enc-id","name":"enc","size":5242880,"file":{},"cTag":"ec2","parentReference":{"id":"sub-root"}})";
          return 0;
        }
        if (req.url.find("/items/enc-id/versions?$select=id") !=
            std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"value":[{"id":"current"},{"id":"ver-old-1"},{"id":"ver-old-0"}]})";
          return 0;
        }
        if (req.url.find("/items/enc-id/versions/ver-old-1") !=
                std::string::npos &&
            req.method == HttpMethod::kDelete) {
          saw_version_delete = true;
          resp.status = 204;
          return 0;
        }
        if (req.url.find("/items/enc-id/permanentDelete") !=
                std::string::npos &&
            req.method == HttpMethod::kPost) {
          saw_permanent_delete = true;
          resp.status = 204;
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                              shared->download_urls);
  static_cast<CloudApiBase *>(api.get())->set_retry_policy({4, 1000, 5000});

  // Site lookup + HTTP 423 retry.
  DriveItem ok_item;
  ASSERT_EQ(api->get_item("locked-id", &ok_item), 0);
  EXPECT_TRUE(saw_site_lookup);
  EXPECT_EQ(locked_423_attempts, 3);

  // Scoped delta tried first -> falls back to /root/delta.
  std::string tok;
  ASSERT_EQ(api->init_change_token(&tok), 0);
  EXPECT_TRUE(saw_scoped_delta);
  EXPECT_TRUE(saw_root_delta_fallback);
  EXPECT_NE(tok.find("token=t1"), std::string::npos);

  // remoteItem cross-drive traversal + download.
  std::vector<DriveItem> children;
  std::string pt;
  ASSERT_EQ(api->list_children("sub-root", &children, &pt), 0);
  ASSERT_EQ(children.size(), 1u);
  EXPECT_EQ(children[0].id, "rem-folder-1");
  EXPECT_EQ(children[0].remote_drive_id, "rem-drv-99");
  std::vector<DriveItem> rem_children;
  ASSERT_EQ(api->list_children("rem-folder-1", &rem_children, &pt), 0);
  ASSERT_EQ(rem_children.size(), 1u);
  EXPECT_EQ(rem_children[0].remote_drive_id, "rem-drv-99");
  char dl_buf[5] = {};
  struct iovec dliov {
    dl_buf, 5
  };
  IovecSink dlsink(&dliov, 1);
  ASSERT_EQ(api->download(rem_children[0], 0, 5, &dlsink), 5);
  EXPECT_TRUE(saw_remote_drive_download);
  EXPECT_EQ(std::string(dl_buf, 5), "HELLO");

  // Post-mkdir 404 retry + SharePoint 0-byte POST /children fallback.
  DriveItem fdir;
  ASSERT_EQ(api->create_folder("sub-root", "newdir", &fdir), 0);
  IovecUploadSource empty_src(nullptr, 0);
  DriveItem empty_out;
  ASSERT_EQ(api->upload_new("fresh-dir", "empty.txt", &empty_src, &empty_out),
            0);
  EXPECT_EQ(post_mkdir_404s, 1);
  EXPECT_TRUE(saw_empty_children_fallback);

  // Encoded filename upload -> decoded name returned.
  std::string small = "abc";
  struct iovec siov {
    small.data(), small.size()
  };
  IovecUploadSource small_src(&siov, 1);
  DriveItem enc_item;
  ASSERT_EQ(api->upload_new("sub-root", "a:b?.txt", &small_src, &enc_item), 0);
  EXPECT_TRUE(saw_encoded_upload);
  EXPECT_EQ(enc_item.name, "a:b?.txt");

  // Large replace (>4 MiB) -> inline fileSystemInfo + no_versions prune.
  VirtualZeroUploadSource five_mb(5ULL * 1024 * 1024);
  DriveItem rep_out;
  ASSERT_EQ(api->upload_replace(enc_item, &five_mb, &rep_out), 0);
  EXPECT_TRUE(saw_session_fsinfo);
  EXPECT_TRUE(saw_version_delete);

  // hard_delete -> POST /permanentDelete.
  ASSERT_EQ(api->remove(enc_item), 0);
  EXPECT_TRUE(saw_permanent_delete);

  // 2. Cold-mount fast_list via OneDrive /delta hydrates full tree in 1 RPC.
  {
    CloudDriveConfig fcfg;
    fcfg.provider = Provider::kOneDrive;
    fcfg.client_id = "cid";
    fcfg.refresh_token = "rt";
    fcfg.access_token = "at";
    fcfg.access_token_expiry = time(nullptr) + 3600;
    fcfg.drive_id = "drv-fl";
    fcfg.fast_list = true;
    fcfg.change_poll_interval_sec = 60;
    ASSERT_EQ(fcfg.finalize(&err), 0);
    auto fshared = make_cloud_drive_shared(fcfg);
    int list_calls = 0;
    int delta_calls = 0;
    auto ftransport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/drives/drv-fl/root?") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"id":"r0","name":"root","folder":{}})";
            return 0;
          }
          if (req.url.find("/drives/drv-fl/root/delta?") != std::string::npos) {
            delta_calls++;
            resp.status = 200;
            resp.body = R"({
              "value":[
                {"id":"r0","name":"root","folder":{}},
                {"id":"d1","name":"sub","folder":{},"parentReference":{"id":"r0"}},
                {"id":"f1","name":"a.txt","size":12,"file":{},"cTag":"v1","parentReference":{"id":"d1"}}
              ],
              "@odata.deltaLink":"https://graph.microsoft.com/v1.0/drives/drv-fl/root/delta?token=fl-tok"
            })";
            return 0;
          }
          list_calls++;
          resp.status = 404;
          return 0;
        });
    auto fapi = new_onedrive_api(fcfg, fshared->tokens, std::move(ftransport),
                                 fshared->download_urls);
    CloudDriveStore fstore(fshared, std::move(fapi), ObjStoreOptions{});
    ASSERT_EQ(fstore.check_bucket(), 0);
    EXPECT_EQ(delta_calls, 1);

    ObjectList root_list, sub_list;
    ASSERT_EQ(fstore.list_dir("/", root_list), 0);
    ASSERT_EQ(fstore.list_dir("/sub", sub_list), 0);
    EXPECT_EQ(root_list.size(), 1u);
    EXPECT_EQ(sub_list.size(), 1u);
    EXPECT_EQ(sub_list[0].name(), "a.txt");
    EXPECT_EQ(list_calls, 0);  // Served 100% from hydrated IdPathCache!
  }
}

TEST(CloudDriveApiTest, GoogleDriveP2AndEnterpriseFeaturesAndEdgeCases) {
  // 1. team_drive_id + acknowledge_abuse + exportSizeLimitExceeded -> -EFBIG +
  //    stop_on_upload_limit -> fast -ENOSPC + custom export_formats +
  //    capabilities(canEdit: false) -> 0444/0555 + fast_list batched listing.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "sec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.team_drive_id = "0ATeamDrv";
    cfg.acknowledge_abuse = true;
    cfg.stop_on_upload_limit = true;
    cfg.export_google_docs = true;
    cfg.export_formats = "document:pdf,spreadsheet:csv";
    cfg.fast_list = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    bool saw_team_root = false;
    bool saw_corpora_drive = false;
    bool saw_change_drive = false;
    bool saw_ack_abuse = false;
    bool saw_pdf_export = false;
    int upload_403_attempts = 0;
    int fast_list_queries = 0;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/files/0ATeamDrv?") != std::string::npos) {
            saw_team_root = true;
            resp.status = 200;
            resp.body =
                R"({"id":"0ATeamDrv","name":"Team","mimeType":"application/vnd.google-apps.folder"})";
            return 0;
          }
          if (req.url.find("/files?q=") != std::string::npos) {
            fast_list_queries++;
            if (req.url.find("corpora=drive") != std::string::npos &&
                req.url.find("driveId=0ATeamDrv") != std::string::npos) {
              saw_corpora_drive = true;
            }
            resp.status = 200;
            if (fast_list_queries == 1) {
              resp.body = R"({"files":[
                {"id":"d1","name":"dir1","mimeType":"application/vnd.google-apps.folder","parents":["0ATeamDrv"],"capabilities":{"canEdit":false}},
                {"id":"d2","name":"dir2","mimeType":"application/vnd.google-apps.folder","parents":["0ATeamDrv"]},
                {"id":"f-ro","name":"locked.bin","mimeType":"application/octet-stream","size":"4","md5Checksum":"m1","parents":["0ATeamDrv"],"capabilities":{"canEdit":false}},
                {"id":"doc-1","name":"Spec","mimeType":"application/vnd.google-apps.document","version":"1","parents":["0ATeamDrv"]},
                {"id":"doc-big","name":"Huge","mimeType":"application/vnd.google-apps.spreadsheet","version":"2","parents":["0ATeamDrv"]}
              ]})";
            } else {
              // Batched multi-parent query for ('d1' in parents or 'd2' in parents)!
              EXPECT_NE(req.url.find("d1"), std::string::npos);
              EXPECT_NE(req.url.find("d2"), std::string::npos);
              resp.body = R"({"files":[
                {"id":"nested-1","name":"inside.txt","mimeType":"text/plain","size":"2","md5Checksum":"m2","parents":["d1"]}
              ]})";
            }
            return 0;
          }
          if (req.url.find("/files/f-ro?alt=media") != std::string::npos) {
            if (req.url.find("acknowledgeAbuse=true") != std::string::npos) {
              saw_ack_abuse = true;
            }
            resp.status = 206;
            resp.body = "ABCD";
            return 0;
          }
          if (req.url.find("/files/doc-1/export") != std::string::npos) {
            if (req.url.find("mimeType=application%2Fpdf") !=
                std::string::npos) {
              saw_pdf_export = true;
            }
            resp.status = 200;
            resp.body = "%PDF-1.7";
            return 0;
          }
          if (req.url.find("/files/doc-big/export") != std::string::npos) {
            resp.status = 403;
            resp.body =
                R"({"error":{"errors":[{"reason":"exportSizeLimitExceeded"}],"message":"Too large to export"}})";
            return 0;
          }
          if (req.url.find("/changes/startPageToken") != std::string::npos) {
            if (req.url.find("driveId=0ATeamDrv") != std::string::npos) {
              saw_change_drive = true;
            }
            resp.status = 200;
            resp.body = R"({"startPageToken":"42"})";
            return 0;
          }
          if (req.url.find("/upload/drive/v3/files") != std::string::npos) {
            upload_403_attempts++;
            resp.status = 403;
            resp.body =
                R"({"error":{"errors":[{"reason":"userRateLimitExceeded"}],"message":"Daily 750GB limit"}})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    static_cast<CloudApiBase *>(api.get())->set_retry_policy({4, 1000, 5000});
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    ASSERT_EQ(store.check_bucket(), 0);
    EXPECT_TRUE(saw_team_root);
    EXPECT_TRUE(saw_corpora_drive);
    EXPECT_EQ(fast_list_queries, 2);  // 3 dirs hydrated in 2 batched queries!

    // Subfolder listing & stat served from fast_list cache (0 extra queries).
    ObjectList d1_list;
    ASSERT_EQ(store.list_dir("/dir1", d1_list), 0);
    ASSERT_EQ(d1_list.size(), 1u);
    EXPECT_EQ(d1_list[0].name(), "inside.txt");
    EXPECT_EQ(fast_list_queries, 2);

    // capabilities(canEdit: false) -> 0444 file / 0555 dir + xattr.
    struct stat st_ro {}, st_dir {};
    ASSERT_EQ(store.stat("/locked.bin", &st_ro, nullptr), 0);
    EXPECT_EQ(st_ro.st_mode, static_cast<mode_t>(S_IFREG | 0444));
    ASSERT_EQ(store.stat("/dir1", &st_dir, nullptr), 0);
    EXPECT_EQ(st_dir.st_mode, static_cast<mode_t>(S_IFDIR | 0555));
    char xbuf[16] = {};
    int xn = store.get_xattr("/locked.bin", "user.clouddrive.read_only", xbuf,
                             sizeof(xbuf));
    ASSERT_EQ(xn, 4);
    EXPECT_EQ(std::string(xbuf, 4), "true");

    // acknowledgeAbuse=true on download.
    char buf[4] = {};
    struct iovec riov {
      buf, 4
    };
    ASSERT_EQ(store.get_object_range("/locked.bin", &riov, 1, 0), 4);
    EXPECT_TRUE(saw_ack_abuse);

    // Custom export_formats -> Spec.pdf exported as application/pdf.
    char pdf[8] = {};
    struct iovec piov {
      pdf, 8
    };
    ASSERT_EQ(store.get_object_range("/Spec.pdf", &piov, 1, 0), 8);
    EXPECT_TRUE(saw_pdf_export);
    EXPECT_EQ(std::string(pdf, 8), "%PDF-1.7");

    // exportSizeLimitExceeded -> -EFBIG.
    ASSERT_EQ(store.get_object_range("/Huge.csv", &piov, 1, 0), -EFBIG);

    // Shared Drive change token carries driveId.
    std::string ctok;
    ASSERT_EQ(store.api()->init_change_token(&ctok), 0);
    EXPECT_TRUE(saw_change_drive);

    // stop_on_upload_limit -> fast -ENOSPC in 1 attempt (no retry loop).
    std::string payload = "hello";
    struct iovec wiov {
      payload.data(), payload.size()
    };
    EXPECT_EQ(store.put_object("/new.txt", &wiov, 1), -ENOSPC);
    EXPECT_EQ(upload_403_attempts, 1);
  }

  // 2. shared_with_me & trashed_only (-EROFS write guard).
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "sec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.trashed_only = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0);
    auto shared = make_cloud_drive_shared(cfg);
    bool saw_trashed_query = false;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/files/root?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"root","name":"MyDrive","mimeType":"application/vnd.google-apps.folder"})";
            return 0;
          }
          if (req.url.find("trashed%20%3D%20true") != std::string::npos) {
            saw_trashed_query = true;
            resp.status = 200;
            resp.body = R"({"files":[{"id":"tr-1","name":"old.txt","mimeType":"text/plain","size":"7","trashed":true}]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ObjectList list;
    ASSERT_EQ(store.list_dir("/", list), 0);
    EXPECT_TRUE(saw_trashed_query);
    ASSERT_EQ(list.size(), 1u);
    EXPECT_EQ(list[0].name(), "old.txt");

    struct stat st {};
    ASSERT_EQ(store.stat("/old.txt", &st, nullptr), 0);
    EXPECT_EQ(st.st_mode, static_cast<mode_t>(S_IFREG | 0444));
    EXPECT_EQ(store.delete_object("/old.txt"), -EROFS);
    EXPECT_EQ(store.rename_object("/old.txt", "/x.txt"), -EROFS);
    EXPECT_EQ(store.truncate_object("/old.txt", 0), -EROFS);
  }

  // 3. shared_with_me virtual root listing + nested folder navigation.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "sec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.shared_with_me = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0);
    auto shared = make_cloud_drive_shared(cfg);
    bool saw_swm_query = false;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/files/root?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"root","name":"MyDrive","mimeType":"application/vnd.google-apps.folder"})";
            return 0;
          }
          if (req.url.find("sharedWithMe%20%3D%20true") != std::string::npos) {
            saw_swm_query = true;
            resp.status = 200;
            resp.body = R"({"files":[{"id":"swm-dir","name":"PartnerDocs","mimeType":"application/vnd.google-apps.folder"}]})";
            return 0;
          }
          if (req.url.find("swm-dir") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"files":[{"id":"swm-f1","name":"notes.txt","mimeType":"text/plain","size":"9"}]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ObjectList root_list, sub_list;
    ASSERT_EQ(store.list_dir("/", root_list), 0);
    EXPECT_TRUE(saw_swm_query);
    ASSERT_EQ(root_list.size(), 1u);
    EXPECT_EQ(root_list[0].name(), "PartnerDocs");
    ASSERT_EQ(store.list_dir("/PartnerDocs", sub_list), 0);
    ASSERT_EQ(sub_list.size(), 1u);
    EXPECT_EQ(sub_list[0].name(), "notes.txt");
  }
}

TEST(CloudDriveMockServerTest, BaiduParallelDlink302Warmup) {
  INIT_PHOTON();
  MockCloudHttpServer server(Provider::kBaidu);
  for (int i = 0; i < 6; i++) {
    std::string nm = "w" + std::to_string(i) + ".txt";
    server.add_node({"/" + nm, nm, "/", false, false,
                     "warm-" + std::to_string(i), "v" + std::to_string(i),
                     "2026-01-01T00:00:00Z", static_cast<uint64_t>(300 + i)});
  }
  uint16_t port = server.start();
  ASSERT_NE(port, 0);

  CloudDriveConfig cfg;
  cfg.provider = Provider::kBaidu;
  cfg.client_id = "ak";
  cfg.client_secret = "sk";
  cfg.refresh_token = "rt";
  cfg.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
  cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port);
  cfg.upload_base_url = "http://127.0.0.1:" + std::to_string(port);
  cfg.tls_verify = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);
  PhotonTransportOptions topts;
  topts.verify_peer = false;
  topts.timeout_us = 10ULL * 1000 * 1000;
  auto transport = std::make_unique<PhotonHttpTransport>(topts);
  auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(transport),
                                 shared->download_urls);
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

  ObjectList listing;
  ASSERT_EQ(store.list_dir("/", listing), 0);
  ASSERT_EQ(listing.size(), 6u);

  int before_fm = server.filemetas_calls();
  // First isolated cold read (w0.txt) executes 1 cheap batch filemetas RPC for
  // all 6 siblings WITHOUT speculatively blocking on sibling 302 CDN redirects.
  char buf[16] = {};
  struct iovec iov {
    buf, 6
  };
  ASSERT_EQ(store.get_object_range("/w0.txt", &iov, 1, 0), 6);
  EXPECT_EQ(std::string(buf, 6), "warm-0");
  EXPECT_EQ(server.filemetas_calls() - before_fm, 1);
  // Siblings must NOT have speculative 302 CDN URLs warmed on a single-file read.
  {
    std::string cached_cdn;
    EXPECT_FALSE(shared->download_urls->get("/w1.txt", "v1", &cached_cdn));
    EXPECT_FALSE(shared->download_urls->get("/w5.txt", "v5", &cached_cdn));
  }

  // Second distinct file read in the same directory (w1.txt) reuses the batch
  // raw dlink (0 extra filemetas) and triggers background async parallel 302
  // CDN warm-up for the remaining siblings (w2..w5).
  ASSERT_EQ(store.get_object_range("/w1.txt", &iov, 1, 0), 6);
  EXPECT_EQ(std::string(buf, 6), "warm-1");
  EXPECT_EQ(server.filemetas_calls() - before_fm, 1);

  for (int wait_i = 0; wait_i < 50; ++wait_i) {
    bool all_hot = true;
    for (int i = 2; i < 6; ++i) {
      std::string id = "/w" + std::to_string(i) + ".txt";
      if (!shared->download_urls->get(id, "v" + std::to_string(i), nullptr)) {
        all_hot = false;
        break;
      }
    }
    if (all_hot) break;
    photon::thread_usleep(10000);
  }

  // Every remaining sibling's final CDN URL is now hot in DownloadUrlCache!
  for (int i = 2; i < 6; i++) {
    std::string id = "/w" + std::to_string(i) + ".txt";
    std::string cached_cdn;
    EXPECT_TRUE(shared->download_urls->get(
        id, "v" + std::to_string(i), &cached_cdn))
        << "missing pre-warmed CDN URL for " << id;
    ASSERT_EQ(store.get_object_range(id, &iov, 1, 0), 6);
    EXPECT_EQ(std::string(buf, 6), "warm-" + std::to_string(i));
  }
  EXPECT_EQ(server.filemetas_calls() - before_fm, 1);
}

TEST(CloudDriveConfigTest, Batch12OptionsRoundtrip) {
  const std::string raw = R"({
    "provider": "gdrive",
    "client_id": "cid",
    "client_secret": "csec",
    "refresh_token": "rt",
    "ignore_office_hash": true,
    "skip_hash_check": true,
    "av_override": true,
    "stop_on_download_limit": true,
    "keep_revision_forever": true,
    "starred_only": true,
    "skip_dangling_shortcuts": true,
    "resource_key": "folder-1/rk-xyz",
    "quota_user": "alice@example.com",
    "journal_min_free_bytes": 134217728,
    "journal_max_failed_entries": 25,
    "async_writeback": true,
    "async_writeback_delay_sec": 7,
    "read_cache": true,
    "read_cache_dir": "/tmp/cd_rc_custom",
    "read_cache_max_bytes": 536870912,
    "read_cache_block_size": 300000
  })";
  CloudDriveConfig cfg;
  std::string err;
  ASSERT_EQ(parse_cloud_drive_config(raw, &cfg, &err), 0) << err;
  EXPECT_TRUE(cfg.ignore_office_hash);
  EXPECT_TRUE(cfg.skip_hash_check);
  EXPECT_TRUE(cfg.av_override);
  EXPECT_TRUE(cfg.stop_on_download_limit);
  EXPECT_TRUE(cfg.keep_revision_forever);
  EXPECT_TRUE(cfg.starred_only);
  EXPECT_TRUE(cfg.skip_dangling_shortcuts);
  EXPECT_EQ(cfg.resource_key, "folder-1/rk-xyz");
  EXPECT_EQ(cfg.quota_user, "alice@example.com");
  EXPECT_EQ(cfg.journal_min_free_bytes, 134217728ULL);
  EXPECT_EQ(cfg.journal_max_failed_entries, 25ULL);
  EXPECT_EQ(cfg.async_writeback_delay_sec, 7ULL);
  EXPECT_TRUE(cfg.read_cache);
  EXPECT_EQ(cfg.read_cache_dir, "/tmp/cd_rc_custom");
  EXPECT_EQ(cfg.read_cache_max_bytes, 536870912ULL);
  // 300000 clamped down to nearest power of 2 >= 64 KiB -> 256 KiB.
  EXPECT_EQ(cfg.read_cache_block_size, 256ULL * 1024);

  CloudDriveConfig cfg2;
  ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &cfg2, &err), 0) << err;
  EXPECT_TRUE(cfg2.ignore_office_hash);
  EXPECT_TRUE(cfg2.skip_hash_check);
  EXPECT_TRUE(cfg2.av_override);
  EXPECT_TRUE(cfg2.stop_on_download_limit);
  EXPECT_TRUE(cfg2.keep_revision_forever);
  EXPECT_TRUE(cfg2.starred_only);
  EXPECT_TRUE(cfg2.skip_dangling_shortcuts);
  EXPECT_EQ(cfg2.resource_key, "folder-1/rk-xyz");
  EXPECT_EQ(cfg2.quota_user, "alice@example.com");
  EXPECT_EQ(cfg2.journal_min_free_bytes, 134217728ULL);
  EXPECT_EQ(cfg2.journal_max_failed_entries, 25ULL);
  EXPECT_EQ(cfg2.async_writeback_delay_sec, 7ULL);
  EXPECT_TRUE(cfg2.read_cache);
  EXPECT_EQ(cfg2.read_cache_dir, "/tmp/cd_rc_custom");
  EXPECT_EQ(cfg2.read_cache_max_bytes, 536870912ULL);
  EXPECT_EQ(cfg2.read_cache_block_size, 256ULL * 1024);
}

TEST(CloudDriveApiTest, OneDriveBatch1SecurityOfficeHashAvAndSharedWithMe) {
  // 1. Same-origin enforcement on deltaLink/nextLink + cross-drive EXDEV +
  //    ignore_office_hash + av_override + accept_gzip.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.api_base_url = "https://graph.microsoft.com/v1.0";
    cfg.drive_id = "drv-primary";
    cfg.expose_remote_items = true;
    cfg.ignore_office_hash = true;
    cfg.av_override = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    bool leaked_to_evil = false;
    bool saw_av_header_resolve = false;
    bool saw_av_header_cdn = false;
    bool saw_patch_move = false;
    bool saw_accept_gzip_meta = false;
    bool saw_accept_gzip_download = false;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("evil.com") != std::string::npos) {
            leaked_to_evil = true;
            resp.status = 200;
            return 0;
          }
          if (req.url.find("/delta?token=latest") != std::string::npos) {
            // Lookalike prefix attack: must be rejected!
            resp.status = 200;
            resp.body =
                R"({"@odata.deltaLink":"https://graph.microsoft.com/v1.0.evil.com/steal"})";
            return 0;
          }
          if (req.url.find("/root/delta?") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"value":[],"@odata.nextLink":"https://attacker.example/v1.0/next"})";
            return 0;
          }
          if (req.url.find("/children?") != std::string::npos &&
              req.method == HttpMethod::kGet) {
            if (req.accept_gzip) saw_accept_gzip_meta = true;
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"r-item","name":"shared.bin","size":4,"remoteItem":{"id":"r-item","size":4,"parentReference":{"driveId":"drv-remote"},"file":{}}}],"@odata.nextLink":"https://graph.microsoft.com/v1.0.evil.com/next"})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch) {
            saw_patch_move = true;
            resp.status = 200;
            return 0;
          }
          if (req.method == HttpMethod::kPut &&
              req.url.find("report.docx") != std::string::npos) {
            resp.status = 200;
            // Deliberately wrong QuickXorHash simulating SharePoint metadata edit.
            resp.body =
                R"({"id":"doc-1","name":"report.docx","size":5,"file":{"hashes":{"quickXorHash":"AAAAAAAAAAAAAAAAAAAAAAAAAAA="}}})";
            return 0;
          }
          if (req.method == HttpMethod::kPut &&
              req.url.find("binary.bin") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"bin-1","name":"binary.bin","size":5,"file":{"hashes":{"quickXorHash":"AAAAAAAAAAAAAAAAAAAAAAAAAAA="}}})";
            return 0;
          }
          if (req.url.find("/items/av-1/content") != std::string::npos) {
            if (req.accept_gzip) saw_accept_gzip_download = true;
            for (const auto &h : req.headers) {
              if (h.name == "Prefer" && h.value == "forceInfectedDownload") {
                saw_av_header_resolve = true;
              }
            }
            resp.status = 302;
            resp.headers.push_back({"Location", "https://cdn.example/av-1"});
            return 0;
          }
          if (req.url == "https://cdn.example/av-1") {
            if (req.accept_gzip) saw_accept_gzip_download = true;
            for (const auto &h : req.headers) {
              if (h.name == "Prefer" && h.value == "forceInfectedDownload") {
                saw_av_header_cdn = true;
              }
            }
            resp.status = 206;
            resp.body = "DATA";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls);
    // Reject malicious deltaLink on init_change_token.
    std::string tok;
    EXPECT_EQ(api->init_change_token(&tok), -EPROTO);
    // Reject tampered delta token on poll_changes without sending request.
    ChangeFeedResult feed;
    EXPECT_EQ(api->poll_changes("https://graph.microsoft.com/v1.0.evil.com/p",
                                &feed),
              -EPROTO);
    // Reject malicious nextLink in fast_list_tree.
    DriveItem root{"root-id", "/", "", true};
    EXPECT_EQ(api->fast_list_tree(root, shared->id_cache.get(), nullptr),
              -EPROTO);
    // Reject malicious nextLink in list_children.
    std::vector<DriveItem> items;
    std::string page_tok;
    EXPECT_EQ(api->list_children("root-id", &items, &page_tok, 10), -EPROTO);
    EXPECT_FALSE(leaked_to_evil);
    EXPECT_TRUE(saw_accept_gzip_meta);

    // Cross-drive move of remoteItem into primary drive -> -EXDEV (no PATCH).
    ASSERT_EQ(items.size(), 1u);
    DriveItem moved;
    EXPECT_EQ(api->move(items[0], "root-id", "moved.bin", &moved), -EXDEV);
    EXPECT_FALSE(saw_patch_move);

    // ignore_office_hash accepts .docx drift, still rejects .bin drift.
    std::string body = "hello";
    struct iovec iov {
      body.data(), body.size()
    };
    IovecUploadSource src(&iov, 1);
    DriveItem uploaded;
    EXPECT_EQ(api->upload_new("root-id", "report.docx", &src, &uploaded), 0);
    EXPECT_EQ(api->upload_new("root-id", "binary.bin", &src, &uploaded), -EIO);

    // av_override attaches Prefer: forceInfectedDownload on resolve + CDN GET.
    DriveItem av_item{"av-1", "a.bin", "root-id", false, 4, {}, "v1"};
    char outbuf[4] = {};
    struct iovec riov {
      outbuf, 4
    };
    IovecSink sink(&riov, 1);
    EXPECT_EQ(api->download(av_item, 0, 4, &sink), 4);
    EXPECT_TRUE(saw_av_header_resolve);
    EXPECT_TRUE(saw_av_header_cdn);
    EXPECT_FALSE(saw_accept_gzip_download);
  }

  // 2. OneDrive shared_with_me virtual root mounts /me/drive/sharedWithMe.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.drive_id = "drv-me";
    cfg.shared_with_me = true;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;
    auto shared = make_cloud_drive_shared(cfg);
    bool saw_shared_with_me = false;
    bool saw_remote_drive_children = false;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/me/drive/sharedWithMe") != std::string::npos) {
            saw_shared_with_me = true;
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"s1","name":"TeamDir","remoteItem":{"id":"rem-dir-1","name":"TeamDir","folder":{},"parentReference":{"driveId":"drv-other"}}}]})";
            return 0;
          }
          if (req.url.find("/drives/drv-other/items/rem-dir-1/children") !=
              std::string::npos) {
            saw_remote_drive_children = true;
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"rem-f1","name":"readme.txt","size":6,"file":{},"parentReference":{"driveId":"drv-other","id":"rem-dir-1"}}]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls);
    EXPECT_FALSE(api->supports_change_polling());
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ObjectList root_list, sub_list;
    ASSERT_EQ(store.list_dir("/", root_list), 0);
    EXPECT_TRUE(saw_shared_with_me);
    ASSERT_EQ(root_list.size(), 1u);
    EXPECT_EQ(root_list[0].name(), "TeamDir");
    ASSERT_EQ(store.list_dir("/TeamDir", sub_list), 0);
    EXPECT_TRUE(saw_remote_drive_children);
    ASSERT_EQ(sub_list.size(), 1u);
    EXPECT_EQ(sub_list[0].name(), "readme.txt");
  }
}

TEST(CloudDriveApiTest, BaiduBatch1FastListErrorCodesAndLocateFailover) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kBaidu;
  cfg.client_id = "ak";
  cfg.client_secret = "sk";
  cfg.refresh_token = "rt";
  cfg.access_token = "at-1";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.root_folder_id = "/apps/ossfs";
  cfg.fast_list = true;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;
  auto shared = make_cloud_drive_shared(cfg);

  int listall_calls = 0;
  int list_calls = 0;
  int token_refreshes = 0;
  int c2_super_calls = 0;
  int c3_super_calls = 0;
  int evil_super_calls = 0;
  int filemetas_calls = 0;
  int retry12_calls = 0;
  bool first_cdn_sign_expired = true;

  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.url.find("/oauth/2.0/token") != std::string::npos) {
          token_refreshes++;
          resp.status = 200;
          resp.body =
              R"({"access_token":"at-2","expires_in":3600,"refresh_token":"rt2"})";
          return 0;
        }
        if (req.url.find("method=listall") != std::string::npos) {
          listall_calls++;
          resp.status = 200;
          if (req.url.find("start=0") != std::string::npos) {
            resp.body =
                R"({"errno":0,"has_more":1,"cursor":2,"list":[
                  {"fs_id":10,"path":"/apps/ossfs/sub","server_filename":"sub","isdir":1,"size":0,"server_mtime":1700000000},
                  {"fs_id":11,"path":"/apps/ossfs/empty","server_filename":"empty","isdir":1,"size":0,"server_mtime":1700000000}
                ]})";
          } else {
            resp.body =
                R"({"errno":0,"has_more":0,"cursor":3,"list":[
                  {"fs_id":12,"path":"/apps/ossfs/sub/a.txt","server_filename":"a.txt","isdir":0,"size":4,"server_mtime":1700000000,"md5":"v1"}
                ]})";
          }
          return 0;
        }
        if (req.url.find("method=list") != std::string::npos) {
          list_calls++;
          resp.status = 200;
          if (req.url.find("dir=%2Fapps&") != std::string::npos) {
            resp.body =
                R"({"errno":0,"list":[{"fs_id":1,"path":"/apps/ossfs","server_filename":"ossfs","isdir":1}]})";
          } else {
            resp.body = R"({"errno":0,"list":[]})";
          }
          return 0;
        }
        if (req.url.find("method=precreate") != std::string::npos) {
          if (req.url.find("access_token=at-1") != std::string::npos) {
            // Baidu 31045 -> forced token refresh!
            resp.status = 200;
            resp.body = R"({"errno":31045,"errmsg":"user not exist"})";
            return 0;
          }
          resp.status = 200;
          resp.body =
              R"({"errno":0,"return_type":1,"uploadid":"up-fo","block_list":[0]})";
          return 0;
        }
        if (req.url.find("method=locateupload") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"servers":[
                {"server":"https://evil.example.com"},
                {"server":"https://c2.pcs.baidu.com"},
                {"server":"https://c3.pcs.baidu.com"}
              ]})";
          return 0;
        }
        if (req.url.rfind("https://evil.example.com", 0) == 0) {
          evil_super_calls++;
          resp.status = 200;
          return 0;
        }
        if (req.url.rfind("https://c2.pcs.baidu.com", 0) == 0) {
          c2_super_calls++;
          resp.status = 502;
          return 0;
        }
        if (req.url.rfind("https://c3.pcs.baidu.com", 0) == 0) {
          c3_super_calls++;
          resp.status = 200;
          resp.body = R"({"errno":0})";
          return 0;
        }
        if (req.url.find("method=create") != std::string::npos) {
          if (req.body.find("sandbox_denied") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"errno":31064,"errmsg":"file is not authorized"})";
            return 0;
          }
          if (retry12_calls++ == 0) {
            // Transient Baidu errno 12 (batch busy) -> retries automatically.
            resp.status = 200;
            resp.body = R"({"errno":12,"errmsg":"busy"})";
            return 0;
          }
          resp.status = 200;
          resp.body =
              R"({"errno":0,"fs_id":99,"path":"/apps/ossfs/up.bin","size":4,"mtime":1700000000,"isdir":0,"md5":"v99"})";
          return 0;
        }
        if (req.url.find("method=filemetas") != std::string::npos) {
          filemetas_calls++;
          resp.status = 200;
          resp.body =
              std::string(R"({"errno":0,"list":[{"fs_id":12,"dlink":"https://d.pcs.baidu.com/dl/)") +
              std::to_string(filemetas_calls) + R"("}]})";
          return 0;
        }
        if (req.url.rfind("https://d.pcs.baidu.com/dl/1", 0) == 0) {
          resp.status = 302;
          resp.headers.push_back(
              {"Location", "https://cdn.baidupcs.com/expired"});
          return 0;
        }
        if (req.url.rfind("https://d.pcs.baidu.com/dl/2", 0) == 0) {
          resp.status = 302;
          resp.headers.push_back(
              {"Location", "https://cdn.baidupcs.com/fresh"});
          return 0;
        }
        if (req.url == "https://cdn.baidupcs.com/expired") {
          first_cdn_sign_expired = false;
          resp.status = 403;
          resp.body = R"({"error_code":31362,"error_msg":"sign expired"})";
          return 0;
        }
        if (req.url == "https://cdn.baidupcs.com/fresh") {
          resp.status = 206;
          resp.body = "GOOD";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(transport),
                                 shared->download_urls);
  static_cast<CloudApiBase *>(api.get())->set_retry_policy({3, 1000, 5000});
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

  // 1. fast_list via listall hydrates 2 pages -> 0 extra list RPCs for subdirs!
  ASSERT_EQ(store.check_bucket(), 0);
  EXPECT_EQ(listall_calls, 2);
  int list_after_boot = list_calls;
  ObjectList sub_entries, empty_entries;
  ASSERT_EQ(store.list_dir("/sub", sub_entries), 0);
  ASSERT_EQ(store.list_dir("/empty", empty_entries), 0);
  EXPECT_EQ(list_calls, list_after_boot);
  ASSERT_EQ(sub_entries.size(), 1u);
  EXPECT_EQ(sub_entries[0].name(), "a.txt");
  EXPECT_TRUE(empty_entries.empty());

  // 2. Upload triggers 31045 token refresh, rejects evil.example.com, fails
  //    over c2 -> c3 on 502, retries errno 12 on create!
  std::string body = "test";
  struct iovec wiov {
    body.data(), body.size()
  };
  ASSERT_EQ(store.put_object("/up.bin", &wiov, 1), 4);
  EXPECT_EQ(token_refreshes, 1);
  EXPECT_EQ(evil_super_calls, 0);
  EXPECT_GT(c2_super_calls, 0);
  EXPECT_EQ(c3_super_calls, 1);
  EXPECT_EQ(retry12_calls, 2);

  // 3. 31064 sandbox path error -> -EACCES.
  EXPECT_EQ(store.put_object("/sandbox_denied/", nullptr, 0), -EACCES);

  // 4. 31362 sign expired on CDN evicts cached links & re-fetches filemetas!
  char buf[4] = {};
  struct iovec riov {
    buf, 4
  };
  ASSERT_EQ(store.get_object_range("/sub/a.txt", &riov, 1, 0), 4);
  EXPECT_FALSE(first_cdn_sign_expired);
  EXPECT_EQ(filemetas_calls, 2);
  EXPECT_EQ(std::string(buf, 4), "GOOD");

  // 5. listall returning errno=20020 (path outside /apps) falls back to BFS
  //    fast_list cleanly.
  {
    CloudDriveConfig bcfg = cfg;
    bcfg.root_folder_id = "/custom";
    auto bshared = make_cloud_drive_shared(bcfg);
    int bfs_list_calls = 0;
    auto btrans = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("method=listall") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"errno":20020,"show_msg":"scope restricted"})";
            return 0;
          }
          if (req.url.find("method=list") != std::string::npos) {
            bfs_list_calls++;
            resp.status = 200;
            if (req.url.find("dir=%2F&") != std::string::npos) {
              resp.body =
                  R"({"errno":0,"list":[{"fs_id":1,"path":"/custom","server_filename":"custom","isdir":1}]})";
            } else if (req.url.find("dir=%2Fcustom&") != std::string::npos) {
              resp.body =
                  R"({"errno":0,"list":[{"fs_id":2,"path":"/custom/sub","server_filename":"sub","isdir":1}]})";
            } else if (req.url.find("dir=%2Fcustom%2Fsub&") !=
                       std::string::npos) {
              resp.body =
                  R"({"errno":0,"list":[{"fs_id":3,"path":"/custom/sub/x.bin","server_filename":"x.bin","isdir":0,"size":5,"md5":"v3"}]})";
            } else {
              resp.body = R"({"errno":0,"list":[]})";
            }
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto bapi = new_baidu_drive_api(bcfg, bshared->tokens, std::move(btrans),
                                    bshared->download_urls);
    CloudDriveStore bstore(bshared, std::move(bapi), ObjStoreOptions{});
    ASSERT_EQ(bstore.check_bucket(), 0);
    int before = bfs_list_calls;
    ObjectList sub;
    ASSERT_EQ(bstore.list_dir("/sub", sub), 0);
    EXPECT_EQ(bfs_list_calls, before);  // Served from BFS fast_list cache!
    ASSERT_EQ(sub.size(), 1u);
    EXPECT_EQ(sub[0].name(), "x.bin");
  }
}

TEST(CloudDriveApiTest,
     GoogleDriveBatch1ShortcutsResourceKeyDownloadLimitAndFilters) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.root_folder_id = "root-1";
  cfg.expose_shortcuts = true;
  cfg.export_google_docs = true;
  cfg.skip_dangling_shortcuts = true;
  cfg.starred_only = true;
  cfg.keep_revision_forever = true;
  cfg.stop_on_download_limit = true;
  cfg.resource_key = "rk-abc";
  cfg.quota_user = "bob@example.com";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;
  auto shared = make_cloud_drive_shared(cfg);

  bool saw_resource_key_header = false;
  bool saw_quota_user = false;
  bool saw_starred_query = false;
  bool saw_keep_rev_forever = false;
  bool saw_shortcut_create = false;
  int dl_quota_attempts = 0;
  int export_calls = 0;

  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        for (const auto &h : req.headers) {
          if (h.name == "X-Goog-Drive-Resource-Keys" &&
              h.value == "root-1/rk-abc") {
            saw_resource_key_header = true;
          }
        }
        if (req.url.find("quotaUser=bob%40example.com") != std::string::npos) {
          saw_quota_user = true;
        }
        if (req.url.find("/files/root-1?") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"id":"root-1","name":"Root","mimeType":"application/vnd.google-apps.folder"})";
          return 0;
        }
        if (req.method == HttpMethod::kPost &&
            req.url.find("/drive/v3/files?") != std::string::npos) {
          if (req.body.find("application/vnd.google-apps.shortcut") !=
                  std::string::npos &&
              req.body.find("\"targetId\":\"f-target\"") != std::string::npos) {
            saw_shortcut_create = true;
            resp.status = 200;
            resp.body =
                R"({"id":"sc-new","name":"link.txt","mimeType":"application/vnd.google-apps.shortcut","parents":["root-1"],"shortcutDetails":{"targetId":"f-target","targetMimeType":"text/plain"}})";
            return 0;
          }
        }
        if (req.method == HttpMethod::kPost &&
            req.url.find("/upload/drive/v3/files") != std::string::npos) {
          if (req.url.find("keepRevisionForever=true") != std::string::npos) {
            saw_keep_rev_forever = true;
          }
          resp.status = 200;
          resp.body =
              R"({"id":"f-up","name":"pinned.bin","mimeType":"application/octet-stream","size":"3","parents":["root-1"]})";
          return 0;
        }
        if (req.url.find("/files/dead-target?") != std::string::npos) {
          resp.status = 404;
          return 0;
        }
        if (req.url.find("/files/f-target?") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"id":"f-target","name":"real.txt","mimeType":"text/plain","size":"5","parents":["root-1"]})";
          return 0;
        }
        if (req.url.find("/files/loop-dir?") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"id":"loop-dir","name":"a","mimeType":"application/vnd.google-apps.folder","parents":["root-1"]})";
          return 0;
        }
        if (req.url.find("/files/f-quota?alt=media") != std::string::npos) {
          dl_quota_attempts++;
          resp.status = 403;
          resp.body =
              R"({"error":{"errors":[{"reason":"downloadQuotaExceeded"}],"message":"Download quota exceeded"}})";
          return 0;
        }
        if (req.url.find("/files/gdoc-1/export?") != std::string::npos) {
          export_calls++;
          resp.status = 200;
          // First export (resolve_item_size) returns 10 bytes; second export
          // (read) shrinks dynamically to 6 bytes!
          resp.body = (export_calls == 1) ? "0123456789" : "012345";
          return 0;
        }
        if (req.url.find("/files?q=") != std::string::npos) {
          if (req.url.find("starred%20%3D%20true") != std::string::npos) {
            saw_starred_query = true;
          }
          if (req.url.find("loop-dir") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"files":[{"id":"sc-self","name":"loop","mimeType":"application/vnd.google-apps.shortcut","parents":["loop-dir"],"shortcutDetails":{"targetId":"loop-dir","targetMimeType":"application/vnd.google-apps.folder"}}]})";
            return 0;
          }
          resp.status = 200;
          resp.body =
              R"({"files":[
                {"id":"f-target","name":"real.txt","mimeType":"text/plain","size":"5","parents":["root-1"]},
                {"id":"sc-dead","name":"broken","mimeType":"application/vnd.google-apps.shortcut","parents":["root-1"],"shortcutDetails":{"targetId":"dead-target","targetMimeType":"text/plain"}},
                {"id":"f-quota","name":"hot.bin","mimeType":"application/octet-stream","size":"10","parents":["root-1"]},
                {"id":"gdoc-1","name":"Notes","mimeType":"application/vnd.google-apps.document","version":"v1","parents":["root-1"]},
                {"id":"loop-dir","name":"a","mimeType":"application/vnd.google-apps.folder","parents":["root-1"]}
              ]})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
  static_cast<CloudApiBase *>(api.get())->set_retry_policy({4, 1000, 5000});
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

  // 1. Listing filters dangling shortcut (sc-dead) and sets starred + rk + quotaUser.
  ObjectList entries;
  ASSERT_EQ(store.list_dir("/", entries), 0);
  EXPECT_TRUE(saw_resource_key_header);
  EXPECT_TRUE(saw_quota_user);
  EXPECT_TRUE(saw_starred_query);
  for (const auto &e : entries) {
    EXPECT_NE(e.name(), "broken");
  }

  // 2. put_symlink creates native shortcut + get_symlink reads relative path back.
  ASSERT_EQ(store.put_symlink("/link.txt", "real.txt"), 8);
  EXPECT_TRUE(saw_shortcut_create);
  std::string link_out;
  ASSERT_EQ(store.get_symlink("/link.txt", link_out), 0);
  EXPECT_EQ(link_out, "real.txt");

  // 3. keep_revision_forever appended on upload.
  std::string up = "abc";
  struct iovec wiov {
    up.data(), up.size()
  };
  ASSERT_EQ(store.put_object("/pinned.bin", &wiov, 1), 3);
  EXPECT_TRUE(saw_keep_rev_forever);

  // 4. stop_on_download_limit fast-fails in 1 attempt with -EDQUOT.
  char qbuf[4] = {};
  struct iovec qiov {
    qbuf, 4
  };
  EXPECT_EQ(store.get_object_range("/hot.bin", &qiov, 1, 0), -EDQUOT);
  EXPECT_EQ(dl_quota_attempts, 1);

  // 5. Shortcut cycle guard (-ELOOP): leaf /a/loop resolves, traversing through
  //    /a/loop/loop returns -ELOOP!
  struct stat st_leaf {};
  ASSERT_EQ(store.stat("/a/loop", &st_leaf, nullptr), 0);
  EXPECT_EQ(store.stat("/a/loop/loop", &st_leaf, nullptr), -ELOOP);

  // 6. Google Docs dynamic export short-read tolerance: size 10 -> shrinks to 6
  //    (bypassing export cache via version bump).
  struct stat st_doc {};
  ASSERT_EQ(store.stat("/Notes.docx", &st_doc, nullptr), 0);
  EXPECT_EQ(st_doc.st_size, 10);
  DriveItem bumped;
  ASSERT_TRUE(shared->id_cache->get("/Notes.docx", &bumped));
  bumped.version = "v2";
  shared->id_cache->put("/Notes.docx", bumped);
  char dbuf[10] = {};
  struct iovec diov {
    dbuf, 10
  };
  ASSERT_EQ(store.get_object_range("/Notes.docx", &diov, 1, 0), 6);
  EXPECT_EQ(std::string(dbuf, 6), "012345");
  ASSERT_EQ(store.stat("/Notes.docx", &st_doc, nullptr), 0);
  EXPECT_EQ(st_doc.st_size, 6);
}

TEST(CloudDriveStoreTest, NonZeroTruncateShrinkAndZeroExtend) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.drive_id = "d1";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0);

  TempDirGuard tmp("cd_trunc");
  auto shared = make_cloud_drive_shared(cfg, {}, tmp.path());
  shared->id_cache->put("/", {"root-id", "/", "", true});

  std::string remote_content = "0123456789";
  int upload_count = 0;
  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.method == HttpMethod::kGet &&
            req.url.find(":/f.bin:") != std::string::npos) {
          resp.status = 200;
          resp.body = R"({"id":"f1","name":"f.bin","size":)" +
                      std::to_string(remote_content.size()) +
                      R"(,"cTag":"v)" + std::to_string(upload_count) +
                      R"(","file":{}})";
          return 0;
        }
        if (req.method == HttpMethod::kGet &&
            req.url.find("/items/f1/content") != std::string::npos) {
          size_t start = 0;
          size_t end = remote_content.size() - 1;
          for (const auto &h : req.headers) {
            if (h.name == "Range" && h.value.rfind("bytes=", 0) == 0) {
              auto spec = h.value.substr(6);
              auto dash = spec.find('-');
              start = std::stoull(spec.substr(0, dash));
              end = std::stoull(spec.substr(dash + 1));
            }
          }
          resp.status = 206;
          resp.body = remote_content.substr(start, end - start + 1);
          return 0;
        }
        if (req.method == HttpMethod::kPut &&
            req.url.find("/items/f1/content") != std::string::npos) {
          upload_count++;
          remote_content = req.body;
          resp.status = 200;
          resp.body = R"({"id":"f1","name":"f.bin","size":)" +
                      std::to_string(remote_content.size()) +
                      R"(,"cTag":"v)" + std::to_string(upload_count) +
                      R"(","file":{}})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });
  auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                              shared->download_urls);
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

  // Shrink 10 -> 4 bytes.
  ASSERT_EQ(store.truncate_object("/f.bin", 4), 0);
  EXPECT_EQ(remote_content, "0123");
  EXPECT_EQ(upload_count, 1);

  // Zero-extend 4 -> 8 bytes.
  ASSERT_EQ(store.truncate_object("/f.bin", 8), 0);
  EXPECT_EQ(remote_content.size(), 8u);
  EXPECT_EQ(remote_content.substr(0, 4), "0123");
  EXPECT_EQ(remote_content.substr(4, 4), std::string(4, '\0'));
  EXPECT_EQ(upload_count, 2);

  // No-op when size already matches.
  ASSERT_EQ(store.truncate_object("/f.bin", 8), 0);
  EXPECT_EQ(upload_count, 2);
}

TEST(CloudDriveJournalTest, FreeSpaceWatermarkTerminalPruningAndDebounce) {
  TempDirGuard tmp("cd_jguard");

  // 1. Huge free-space watermark returns -ENOSPC without creating files.
  {
    UploadJournal j(tmp.path() + "/j_nospc", Provider::kOneDrive,
                    std::numeric_limits<uint64_t>::max() / 2, 10);
    ASSERT_EQ(j.init(), 0);
    std::string data = "abc";
    struct iovec iov {
      data.data(), data.size()
    };
    IovecUploadSource src(&iov, 1);
    UploadJournalEntry e;
    EXPECT_EQ(j.begin_upload("/a.txt", "", "r", "a.txt", "", &src, &e),
              -ENOSPC);
    EXPECT_EQ(j.enqueue_async_upload("/a.txt", "", "r", "a.txt", "", &src, &e),
              -ENOSPC);
    EXPECT_TRUE(j.list_entries().empty());
  }

  // 2. Terminal failed cap prunes oldest kFailed entries beyond limit (3 -> 2
  //    on reload) while preserving kConflict user copies (M9).
  {
    std::string jdir = tmp.path() + "/j_prune";
    UploadJournal j(jdir, Provider::kOneDrive, 0, 3);
    ASSERT_EQ(j.init(), 0);
    for (int i = 0; i < 5; i++) {
      std::string data = "payload-" + std::to_string(i);
      struct iovec iov {
        data.data(), data.size()
      };
      IovecUploadSource src(&iov, 1);
      UploadJournalEntry e;
      ASSERT_EQ(j.begin_upload("/f" + std::to_string(i), "id", "r",
                               "f" + std::to_string(i), "v0", &src, &e),
                0);
      j.mark_failed(e.entry_id, -EINVAL);
    }
    EXPECT_EQ(j.list_entries().size(), 3u);
    UploadJournal reloaded(jdir, Provider::kOneDrive, 0, 2);
    ASSERT_EQ(reloaded.init(), 0);
    EXPECT_EQ(reloaded.list_entries().size(), 2u);
  }

  // 3. Debounce delay coalesces rapid bursts and promote_all_delayed_entries()
  //    flushes immediately on unmount.
  {
    UploadJournal j(tmp.path() + "/j_debounce", Provider::kOneDrive, 0, 100);
    ASSERT_EQ(j.init(), 0);
    for (int i = 1; i <= 4; i++) {
      std::string data = "ver-" + std::to_string(i);
      struct iovec iov {
        data.data(), data.size()
      };
      IovecUploadSource src(&iov, 1);
      UploadJournalEntry e;
      ASSERT_EQ(
          j.enqueue_async_upload("/hot.txt", "", "r", "hot.txt", "", &src, &e,
                                 60 /*delay_sec*/),
          0);
    }
    EXPECT_EQ(j.active_count(), 1u);
    EXPECT_FALSE(j.has_due_pending());
    j.promote_all_delayed_entries();
    EXPECT_TRUE(j.has_due_pending());
    UploadJournalEntry claimed;
    ASSERT_TRUE(j.claim_one_due_entry(&claimed));
    EXPECT_EQ(claimed.file_size, 5u);
    j.complete(claimed.entry_id);
  }
}

TEST(CloudDriveReadCacheTest,
     SparseBlocksPersistAcrossRestartVersionInvalidateAndLruEvict) {
  TempDirGuard tmp("cd_rc");
  const std::string rc_dir = tmp.path() + "/cache";

  // 1. Store integration: aligned block fill, cache hit, sparse hole, restart
  //    persistence, and automatic version invalidation.
  const size_t kFileSize = 200 * 1024;  // 200 KiB -> 4 blocks of 64 KiB
  std::string payload(kFileSize, '\0');
  for (size_t i = 0; i < kFileSize; i++) {
    payload[i] = static_cast<char>('A' + (i % 26));
  }
  std::string version = "etag-v1";
  int remote_downloads = 0;

  auto make_store = [&](std::shared_ptr<CloudDriveShared> *shared_out) {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.drive_id = "d1";
    cfg.read_cache = true;
    cfg.read_cache_dir = rc_dir;
    cfg.read_cache_block_size = 64 * 1024;
    cfg.read_cache_max_bytes = 512 * 1024;
    std::string err;
    EXPECT_EQ(cfg.finalize(&err), 0);
    auto shared = make_cloud_drive_shared(cfg);
    shared->id_cache->put("/", {"root", "/", "", true});
    shared->id_cache->put(
        "/big.bin", {"id-big", "big.bin", "root", false, kFileSize, {}, version});
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/items/id-big/content") != std::string::npos) {
            remote_downloads++;
            size_t start = 0, end = payload.size() - 1;
            for (const auto &h : req.headers) {
              if (h.name == "Range" && h.value.rfind("bytes=", 0) == 0) {
                auto spec = h.value.substr(6);
                auto dash = spec.find('-');
                start = std::stoull(spec.substr(0, dash));
                end = std::stoull(spec.substr(dash + 1));
              }
            }
            resp.status = 206;
            resp.body = payload.substr(start, end - start + 1);
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls);
    *shared_out = shared;
    return std::make_unique<CloudDriveStore>(shared, std::move(api),
                                             ObjStoreOptions{});
  };

  {
    std::shared_ptr<CloudDriveShared> shared;
    auto store = make_store(&shared);
    ASSERT_NE(store->read_cache(), nullptr);

    // Cold read in block 0 -> downloads [0, 64 KiB).
    std::string buf(4096, '\0');
    struct iovec iov {
      buf.data(), buf.size()
    };
    ASSERT_EQ(store->get_object_range("/big.bin", &iov, 1, 1000), 4096);
    EXPECT_EQ(buf, payload.substr(1000, 4096));
    EXPECT_EQ(remote_downloads, 1);

    // Second read elsewhere in block 0 -> served from local sparse disk cache!
    ASSERT_EQ(store->get_object_range("/big.bin", &iov, 1, 10000), 4096);
    EXPECT_EQ(buf, payload.substr(10000, 4096));
    EXPECT_EQ(remote_downloads, 1);
    EXPECT_EQ(store->read_cache()->hits(), 1u);

    // Read block 2 (skipping block 1 -> sparse hole!).
    ASSERT_EQ(store->get_object_range("/big.bin", &iov, 1, 132000), 4096);
    EXPECT_EQ(buf, payload.substr(132000, 4096));
    EXPECT_EQ(remote_downloads, 2);
    EXPECT_EQ(store->read_cache()->total_present_bytes(), 128ULL * 1024);
  }

  // Simulated remount: fresh SparseReadCache reloads .meta + .sparse from disk!
  {
    std::shared_ptr<CloudDriveShared> shared;
    auto store = make_store(&shared);
    EXPECT_EQ(store->read_cache()->entry_count(), 1u);
    std::string buf(4096, '\0');
    struct iovec iov {
      buf.data(), buf.size()
    };
    // Both block 0 and block 2 hit disk cache with ZERO remote downloads!
    ASSERT_EQ(store->get_object_range("/big.bin", &iov, 1, 2000), 4096);
    EXPECT_EQ(buf, payload.substr(2000, 4096));
    ASSERT_EQ(store->get_object_range("/big.bin", &iov, 1, 140000), 4096);
    EXPECT_EQ(buf, payload.substr(140000, 4096));
    EXPECT_EQ(remote_downloads, 2);

    // Remote version bump automatically misses stale v1 cache!
    version = "etag-v2";
    payload[2000] = '!';
    shared->id_cache->put(
        "/big.bin", {"id-big", "big.bin", "root", false, kFileSize, {}, version});
    ASSERT_EQ(store->get_object_range("/big.bin", &iov, 1, 2000), 4096);
    EXPECT_EQ(buf[0], '!');
    EXPECT_EQ(remote_downloads, 3);
  }

  // 2. LRU eviction enforces max_bytes cap.
  {
    SparseReadCache lru(tmp.path() + "/lru", 128 * 1024 /*max*/,
                        64 * 1024 /*block*/);
    ASSERT_EQ(lru.init(), 0);
    std::string blk(64 * 1024, 'Z');
    for (int i = 0; i < 4; i++) {
      std::string k = SparseReadCache::make_key(Provider::kOneDrive,
                                                "item-" + std::to_string(i),
                                                "v1");
      ASSERT_EQ(lru.write_aligned_blocks(k, "item-" + std::to_string(i),
                                         64 * 1024, 0, blk.data(), blk.size()),
                0);
    }
    EXPECT_LE(lru.total_present_bytes(), 128ULL * 1024);
    EXPECT_LE(lru.entry_count(), 2u);
  }
}


TEST(CloudDriveTransportTest, GzipDecompressionAndBombProtection) {
  // 1. Direct gzip_decompress unit checks (roundtrip, corrupt, bomb cap).
  std::string plain = "{\"files\":[";
  for (int i = 0; i < 200; i++) {
    if (i > 0) plain += ",";
    plain += "{\"id\":\"id-" + std::to_string(i) + "\"}";
  }
  plain += "]}";
  std::string gz = gzip_compress_for_test(plain);
  ASSERT_LT(gz.size(), plain.size() / 2);

  std::string decoded;
  ASSERT_EQ(gzip_decompress(gz, 1024 * 1024, &decoded), 0);
  EXPECT_EQ(decoded, plain);
  // Bomb cap exceeded -> -EFBIG.
  EXPECT_EQ(gzip_decompress(gz, 128, &decoded), -EFBIG);
  // Corrupt payload -> -EPROTO.
  EXPECT_EQ(gzip_decompress("not-a-gzip-stream", 1024, &decoded), -EPROTO);

  // 2. End-to-end PhotonHttpTransport sends Accept-Encoding: gzip and
  //    transparently decompresses Content-Encoding: gzip response.
  INIT_PHOTON();
  auto tcp = photon::net::new_tcp_socket_server();
  ASSERT_NE(tcp, nullptr);
  DEFER(delete tcp);
  ASSERT_EQ(tcp->bind_v4localhost(0), 0);
  ASSERT_EQ(tcp->listen(), 0);
  uint16_t port = tcp->getsockname().port;

  std::atomic<bool> saw_accept_gzip{false};
  auto http_srv = photon::net::http::new_http_server();
  DEFER(delete http_srv);
  http_srv->add_handler(
      new LambdaHttpHandler(
          [&](photon::net::http::Request &req,
              photon::net::http::Response &resp) {
            auto ae = req.headers["Accept-Encoding"];
            if (std::string(ae).find("gzip") != std::string::npos) {
              saw_accept_gzip.store(true);
              resp.set_result(200);
              resp.headers.insert("Content-Encoding", "gzip");
              resp.headers.content_length(gz.size());
              resp.write(gz.data(), gz.size());
            } else {
              resp.set_result(200);
              resp.headers.content_length(plain.size());
              resp.write(plain.data(), plain.size());
            }
            return 0;
          }),
      true);
  tcp->set_handler(http_srv->get_connection_handler());
  tcp->start_loop(false);
  DEFER(tcp->terminate());

  PhotonTransportOptions topts;
  topts.verify_peer = false;
  PhotonHttpTransport transport(topts);
  HttpRequest req;
  req.url = "http://127.0.0.1:" + std::to_string(port) + "/list";
  req.authenticated = false;
  req.accept_gzip = true;
  HttpResponse resp;
  ASSERT_EQ(transport.send(req, resp), 0);
  EXPECT_TRUE(saw_accept_gzip.load());
  EXPECT_EQ(resp.status, 200);
  EXPECT_EQ(resp.body, plain);
}

TEST(CloudDriveTransportTest, SharedEndpointResolverDeduplicatesDnsAcrossVcpus) {
  INIT_PHOTON();
  auto tcp = photon::net::new_tcp_socket_server();
  ASSERT_NE(tcp, nullptr);
  DEFER(delete tcp);
  ASSERT_EQ(tcp->bind_v4localhost(0), 0);
  ASSERT_EQ(tcp->listen(), 0);
  uint16_t port = tcp->getsockname().port;

  auto http_srv = photon::net::http::new_http_server();
  DEFER(delete http_srv);
  http_srv->add_handler(
      new LambdaHttpHandler(
          [](photon::net::http::Request &, photon::net::http::Response &resp) {
            resp.set_result(200);
            resp.headers.content_length(2);
            resp.write("ok", 2);
            return 0;
          }),
      true);
  tcp->set_handler(http_srv->get_connection_handler());
  tcp->start_loop(false);
  DEFER(tcp->terminate());

  auto shared_resolver = std::make_shared<SharedEndpointResolver>();
  std::atomic<int> ok_count{0};
  auto run_vcpu_and_wait = [&]() {
    std::atomic<bool> done{false};
    std::thread th([&]() {
      INIT_PHOTON();
      PhotonTransportOptions topts;
      topts.verify_peer = false;
      topts.enable_ipv4 = true;
      topts.enable_ipv6 = false;
      topts.shared_resolver = shared_resolver;
      PhotonHttpTransport transport(topts);
      HttpRequest req;
      req.url = "http://localhost:" + std::to_string(port) + "/ping";
      req.authenticated = false;
      HttpResponse resp;
      if (transport.send(req, resp) == 0 && resp.status == 200 &&
          resp.body == "ok") {
        ok_count.fetch_add(1);
      }
      done.store(true);
    });
    while (!done.load()) photon::thread_usleep(5000);
    th.join();
  };

  run_vcpu_and_wait();
  ASSERT_EQ(shared_resolver->dns_fetch_count(), 1u);
  run_vcpu_and_wait();
  EXPECT_EQ(ok_count.load(), 2);
  // Second vCPU reused cached DNS record -> still only 1 fetch total!
  EXPECT_EQ(shared_resolver->dns_fetch_count(), 1u);
  EXPECT_GE(shared_resolver->cache_size(), 1u);
}


TEST(CloudDriveTransportTest, TlsHostnameAndIpVerificationRejectsMismatch) {
  TempDirGuard tmp("cd_tls");

  auto run_tls_case = [&](const std::string &san, const std::string &req_host,
                          int *out_status) -> int {
    INIT_PHOTON();
    std::string ca_pem, leaf_cert, leaf_key;
    EXPECT_TRUE(generate_test_ca_and_leaf(san, &ca_pem, &leaf_cert, &leaf_key));
    std::string ca_path = tmp.path() + "/ca_" + req_host + ".pem";
    {
      std::ofstream ofs(ca_path);
      ofs << ca_pem;
    }

    auto *srv_tls = photon::net::new_tls_context(leaf_cert.c_str(),
                                                 leaf_key.c_str(), nullptr);
    EXPECT_NE(srv_tls, nullptr);
    DEFER(delete srv_tls);

    auto *raw_tcp = photon::net::new_tcp_socket_server();
    EXPECT_NE(raw_tcp, nullptr);
    auto *tls_srv = photon::net::new_tls_server(srv_tls, raw_tcp, true);
    EXPECT_NE(tls_srv, nullptr);
    DEFER(delete tls_srv);
    EXPECT_EQ(tls_srv->bind_v4localhost(0), 0);
    EXPECT_EQ(tls_srv->listen(), 0);
    uint16_t port = tls_srv->getsockname().port;

    auto *http_srv = photon::net::http::new_http_server();
    DEFER(delete http_srv);
    http_srv->add_handler(
        new LambdaHttpHandler([](photon::net::http::Request &,
                                 photon::net::http::Response &resp) {
          resp.set_result(200);
          resp.headers.content_length(2);
          resp.write("ok", 2);
          return 0;
        }),
        true);
    tls_srv->set_handler(http_srv->get_connection_handler());
    tls_srv->start_loop(false);
    DEFER(tls_srv->terminate());

    PhotonTransportOptions topts;
    topts.verify_peer = true;
    topts.ca_file = ca_path;
    topts.enable_ipv4 = true;
    topts.enable_ipv6 = false;
    topts.timeout_us = 5ULL * 1000 * 1000;
    PhotonHttpTransport transport(topts);
    HttpRequest req;
    req.url = "https://" + req_host + ":" + std::to_string(port) + "/check";
    req.authenticated = false;
    HttpResponse resp;
    int r = transport.send(req, resp);
    *out_status = resp.status;
    return r;
  };

  // 1. Valid IP SAN matches 127.0.0.1 -> TLS handshake & HTTP 200 succeed!
  int st_ok = 0;
  EXPECT_EQ(run_tls_case("IP:127.0.0.1", "127.0.0.1", &st_ok), 0);
  EXPECT_EQ(st_ok, 200);

  // 2. Valid DNS SAN matches localhost -> SSL_set1_host passes & HTTP 200!
  int st_dns_ok = 0;
  EXPECT_EQ(run_tls_case("DNS:localhost", "localhost", &st_dns_ok), 0);
  EXPECT_EQ(st_dns_ok, 200);

  // 3. Trusted CA chain but mismatched SAN (DNS:wrong.example.test) when
  //    connecting to localhost -> REJECTED by SSL_set1_host!
  int st_dns_bad = 0;
  EXPECT_LT(run_tls_case("DNS:wrong.example.test", "localhost", &st_dns_bad),
            0);

  // 4. Trusted CA chain but mismatched IP SAN when connecting to 127.0.0.1 ->
  //    REJECTED by X509_VERIFY_PARAM_set1_ip_asc!
  int st_ip_bad = 0;
  EXPECT_LT(run_tls_case("DNS:wrong.example.test", "127.0.0.1", &st_ip_bad), 0);
}

TEST(CloudDriveConfigTest, AdaptivePrefetchAndBatchMetaRefreshConfig) {
  std::string err;
  // 1. Defaults enabled on all providers.
  {
    CloudDriveConfig cfg;
    ASSERT_EQ(parse_cloud_drive_config(
                  R"({"provider":"onedrive","client_id":"cid","refresh_token":"rt"})",
                  &cfg, &err),
              0)
        << err;
    EXPECT_TRUE(cfg.adaptive_prefetch);
    EXPECT_EQ(cfg.adaptive_prefetch_initial_size, 2ULL * 1024 * 1024);
    EXPECT_EQ(cfg.adaptive_prefetch_max_size, 64ULL * 1024 * 1024);
    EXPECT_EQ(cfg.random_refill_unit, 0u);
    EXPECT_TRUE(cfg.batch_meta_refresh);
    EXPECT_EQ(cfg.batch_meta_refresh_max_size, 20u);
    EXPECT_EQ(cfg.batch_meta_refresh_coalesce_ms, 0u);
    EXPECT_FALSE(cfg.batch_meta_refresh_async_siblings);
  }
  // 2. Clamping and explicit disable + custom roundtrip.
  {
    CloudDriveConfig cfg;
    ASSERT_EQ(
        parse_cloud_drive_config(
            R"({"provider":"onedrive","client_id":"cid","refresh_token":"rt",)"
            R"("adaptive_prefetch":false,"adaptive_prefetch_initial_size":524288,)"
            R"("adaptive_prefetch_max_size":268435456,"random_refill_unit":1048576,)"
            R"("batch_meta_refresh":false,"batch_meta_refresh_max_size":80,)"
            R"("batch_meta_refresh_coalesce_ms":15,)"
            R"("batch_meta_refresh_async_siblings":true})",
            &cfg, &err),
        0)
        << err;
    EXPECT_FALSE(cfg.adaptive_prefetch);
    EXPECT_EQ(cfg.adaptive_prefetch_initial_size, 1ULL * 1024 * 1024);
    EXPECT_EQ(cfg.adaptive_prefetch_max_size, 128ULL * 1024 * 1024);
    EXPECT_EQ(cfg.random_refill_unit, 1048576u);
    EXPECT_FALSE(cfg.batch_meta_refresh);
    // OneDrive caps batch size at 20.
    EXPECT_EQ(cfg.batch_meta_refresh_max_size, 20u);
    EXPECT_EQ(cfg.batch_meta_refresh_coalesce_ms, 15u);
    EXPECT_TRUE(cfg.batch_meta_refresh_async_siblings);

    CloudDriveConfig rt;
    ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &rt, &err), 0) << err;
    EXPECT_FALSE(rt.adaptive_prefetch);
    EXPECT_EQ(rt.adaptive_prefetch_initial_size, 1ULL * 1024 * 1024);
    EXPECT_EQ(rt.adaptive_prefetch_max_size, 128ULL * 1024 * 1024);
    EXPECT_EQ(rt.random_refill_unit, 1048576u);
    EXPECT_FALSE(rt.batch_meta_refresh);
    EXPECT_EQ(rt.batch_meta_refresh_max_size, 20u);
    EXPECT_EQ(rt.batch_meta_refresh_coalesce_ms, 15u);
    EXPECT_TRUE(rt.batch_meta_refresh_async_siblings);
  }
  // 3. Google Drive / Baidu allow batch_meta_refresh_max_size up to 100.
  {
    CloudDriveConfig cfg;
    ASSERT_EQ(
        parse_cloud_drive_config(
            R"({"provider":"gdrive","client_id":"cid","client_secret":"sec",)"
            R"("refresh_token":"rt","batch_meta_refresh_max_size":100})",
            &cfg, &err),
        0)
        << err;
    EXPECT_EQ(cfg.batch_meta_refresh_max_size, 100u);
  }
}


}  // namespace
}  // namespace clouddrive
}  // namespace OssFileSystem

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

#include <sys/un.h>

#include "admin/uds_server.h"
#include "test_clouddrive_harness.h"

namespace OssFileSystem {
namespace clouddrive {
namespace {
using namespace test_harness;

// ==================== Pure Utility & Cache Unit Tests ====================

TEST(CloudDriveUtilTest, ProviderAndEscaping) {
  EXPECT_EQ(parse_provider("gdrive"), Provider::kGoogleDrive);
  EXPECT_EQ(parse_provider("GoogleDrive"), Provider::kGoogleDrive);
  EXPECT_EQ(parse_provider("google_drive"), Provider::kGoogleDrive);
  EXPECT_EQ(parse_provider("OneDrive"), Provider::kOneDrive);
  EXPECT_EQ(parse_provider("baidu"), Provider::kBaidu);
  EXPECT_EQ(parse_provider("BaiduPan"), Provider::kBaidu);
  EXPECT_EQ(parse_provider("baidu_netdisk"), Provider::kBaidu);
  EXPECT_STREQ(provider_name(Provider::kBaidu), "baidu");
  EXPECT_EQ(parse_provider("s3"), Provider::kS3);
  EXPECT_EQ(parse_provider("rustfs"), Provider::kS3);
  EXPECT_EQ(parse_provider("minio"), Provider::kS3);
  EXPECT_STREQ(provider_name(Provider::kS3), "s3");
  EXPECT_EQ(parse_provider("nonexistent_cloud"), Provider::kUnknown);

  EXPECT_EQ(json_escape("a\"b\\c\n\t"), "a\\\"b\\\\c\\n\\t");
  EXPECT_EQ(url_encode("a b/c+d"), "a%20b%2Fc%2Bd");
  EXPECT_EQ(url_encode("a/b c", true), "a/b%20c");
  EXPECT_EQ(gdrive_query_escape("o'reilly\\file"), "o\\'reilly\\\\file");
}

TEST(CloudDriveUtilTest, Rfc3339AndPathHelpers) {
  struct timespec ts {};
  ASSERT_TRUE(parse_rfc3339("1970-01-01T00:00:05.123Z", &ts));
  EXPECT_EQ(ts.tv_sec, 5);
  EXPECT_EQ(ts.tv_nsec, 123000000);

  ASSERT_TRUE(parse_rfc3339("1970-01-01T08:00:10+08:00", &ts));
  EXPECT_EQ(ts.tv_sec, 10);
  EXPECT_EQ(ts.tv_nsec, 0);

  EXPECT_FALSE(parse_rfc3339("not-a-timestamp", &ts));
  EXPECT_FALSE(parse_rfc3339("2024-13-01T00:00:00Z", &ts));

  bool trailing = false;
  EXPECT_EQ(normalize_path("", &trailing), "/");
  EXPECT_FALSE(trailing);
  EXPECT_EQ(normalize_path("///a//b/", &trailing), "/a/b");
  EXPECT_TRUE(trailing);

  std::string_view parent, name;
  split_path("/a", &parent, &name);
  EXPECT_EQ(parent, "/");
  EXPECT_EQ(name, "a");
  split_path("/a/b/c", &parent, &name);
  EXPECT_EQ(parent, "/a/b");
  EXPECT_EQ(name, "c");

  EXPECT_EQ(join_path("/", "a"), "/a");
  EXPECT_EQ(join_path("/a", "b"), "/a/b");

  EXPECT_TRUE(is_valid_posix_name("foo.txt"));
  EXPECT_FALSE(is_valid_posix_name(""));
  EXPECT_FALSE(is_valid_posix_name("."));
  EXPECT_FALSE(is_valid_posix_name(".."));
  EXPECT_FALSE(is_valid_posix_name("a/b"));
}

TEST(CloudDriveUtilTest, DuplicateDisambiguation) {
  std::vector<DriveItem> items = {
      {"id_bbb_123456789", "report.pdf", "root", false, 200, {}, "v2"},
      {"id_aaa_123456789", "report.pdf", "root", false, 100, {}, "v1"},
      {"id_unique", "notes.txt", "root", false, 50, {}, "v3"},
      {"id_bad", "bad/name", "root", false, 10, {}, "v4"},
  };
  disambiguate_duplicate_names(items);
  ASSERT_EQ(items.size(), 3u);

  std::vector<std::string> names;
  for (const auto &it : items) names.push_back(it.name);
  std::sort(names.begin(), names.end());
  EXPECT_EQ(names[0], "notes.txt");
  EXPECT_EQ(names[1], "report~id_aaa_12345.pdf");
  EXPECT_EQ(names[2], "report~id_bbb_12345.pdf");
  EXPECT_TRUE(looks_disambiguated("report~id_aaa_12345.pdf"));
  EXPECT_FALSE(looks_disambiguated("notes.txt"));

  // Long name stays <= 255 bytes.
  std::string long_name(250, 'x');
  long_name += ".txt";
  std::string d = disambiguated_name(long_name, "1234567890abcdef");
  EXPECT_LE(d.size(), 255u);
  EXPECT_EQ(d.substr(d.size() - 4), ".txt");
}

TEST(CloudDriveUtilTest, RetryPolicyAndErrno) {
  RetryPolicy p;
  p.base_delay_us = 100;
  p.max_delay_us = 1000;
  EXPECT_EQ(p.delay_us(1), 100u);
  EXPECT_EQ(p.delay_us(2), 200u);
  EXPECT_EQ(p.delay_us(10), 1000u);
  EXPECT_EQ(parse_retry_after_us(" 3 "), 3000000u);
  EXPECT_EQ(parse_retry_after_us("abc"), 0u);
  EXPECT_EQ(p.delay_us(1, "2"), 1000u);  // capped at max_delay_us

  EXPECT_EQ(http_status_to_errno(404), -ENOENT);
  EXPECT_EQ(http_status_to_errno(409), -EEXIST);
  EXPECT_EQ(http_status_to_errno(429), -EAGAIN);
  EXPECT_EQ(http_status_to_errno(507), -ENOSPC);
  EXPECT_EQ(http_status_to_errno(200), 0);
}

TEST(CloudDriveIdCacheTest, SubtreeEraseAndMove) {
  IdPathCache cache(60ULL * 1000 * 1000, 10ULL * 1000 * 1000);
  cache.put("/a", {"id_a", "a", "root", true, 0, {}, ""});
  cache.put("/a/f1", {"id_f1", "f1", "id_a", false, 10, {}, "e1"});
  cache.put("/a/sub/f2", {"id_f2", "f2", "id_sub", false, 20, {}, "e2"});
  cache.put("/a b", {"id_ab", "a b", "root", false, 30, {}, "e3"});

  cache.move_subtree("/a", "/b");
  DriveItem got;
  EXPECT_FALSE(cache.get("/a", &got));
  EXPECT_FALSE(cache.get("/a/f1", &got));
  ASSERT_TRUE(cache.get("/b", &got));
  EXPECT_EQ(got.name, "b");
  ASSERT_TRUE(cache.get("/b/f1", &got));
  EXPECT_EQ(got.id, "id_f1");
  ASSERT_TRUE(cache.get("/b/sub/f2", &got));
  EXPECT_EQ(got.id, "id_f2");
  ASSERT_TRUE(cache.get("/a b", &got));  // sibling prefix unaffected

  cache.erase_subtree("/b");
  EXPECT_FALSE(cache.get("/b", &got));
  EXPECT_FALSE(cache.get("/b/f1", &got));
  EXPECT_TRUE(cache.get("/a b", &got));

  // sync_dir_children keeps live subtrees and prunes vanished children.
  cache.put("/live_dir", {"id_live", "live_dir", "root", true, 0, {}, ""});
  cache.put("/live_dir/child",
            {"id_lc", "child", "id_live", false, 5, {}, "v1"});
  cache.put("/gone_dir", {"id_gone", "gone_dir", "root", true, 0, {}, ""});
  cache.put("/gone_dir/nested",
            {"id_gn", "nested", "id_gone", false, 6, {}, "v1"});
  std::vector<DriveItem> fresh_root = {
      {"id_ab", "a b", "root", false, 30, {}, "e3"},
      {"id_live", "live_dir", "root", true, 0, {}, ""},
  };
  cache.sync_dir_children("/", fresh_root);
  EXPECT_TRUE(cache.get("/a b", &got));
  EXPECT_TRUE(cache.get("/live_dir", &got));
  EXPECT_TRUE(cache.get("/live_dir/child", &got));
  EXPECT_FALSE(cache.get("/gone_dir", &got));
  EXPECT_FALSE(cache.get("/gone_dir/nested", &got));
}

TEST(CloudDriveConfigTest, ParseLayoutsAndValidation) {
  const char *rclone_json = R"({
    "provider": "onedrive",
    "client_id": "cid",
    "drive_id": "drv-123",
    "upload_chunk_size": 5242880,
    "token": {
      "access_token": "at-init",
      "refresh_token": "rt-init",
      "expiry": "2099-01-01T00:00:00Z"
    }
  })";
  CloudDriveConfig cfg;
  std::string err;
  ASSERT_EQ(parse_cloud_drive_config(rclone_json, &cfg, &err), 0) << err;
  EXPECT_EQ(cfg.provider, Provider::kOneDrive);
  EXPECT_EQ(cfg.refresh_token, "rt-init");
  EXPECT_EQ(cfg.drive_id, "drv-123");
  // 5 MiB aligns down to 4 * 1280 KiB = 5120 KiB.
  EXPECT_EQ(cfg.upload_chunk_size, 4ULL * 1280 * 1024);

  CloudDriveConfig bad;
  EXPECT_LT(parse_cloud_drive_config("{\"provider\":\"gdrive\"}", &bad, &err),
            0);
  EXPECT_FALSE(err.empty());

  const char *baidu_json = R"({
    "provider": "baidu",
    "client_id": "bd-ak",
    "client_secret": "bd-sk",
    "refresh_token": "bd-rt",
    "root_folder_id": "/apps/ossfs"
  })";
  CloudDriveConfig bd_cfg;
  ASSERT_EQ(parse_cloud_drive_config(baidu_json, &bd_cfg, &err), 0) << err;
  EXPECT_EQ(bd_cfg.provider, Provider::kBaidu);
  EXPECT_EQ(bd_cfg.api_base_url, "https://pan.baidu.com");
  EXPECT_EQ(bd_cfg.upload_base_url, "https://d.pcs.baidu.com");
  EXPECT_EQ(bd_cfg.upload_chunk_size, 4ULL * 1024 * 1024);
}

TEST(CloudDriveOAuthTest, RefreshesTokenAndPersistsRotation) {
  TempDirGuard dir("cd_oauth_test");
  std::string cfg_path = dir.path() + "/cfg.json";
  {
    std::ofstream ofs(cfg_path);
    ofs << R"({
      "provider": "onedrive",
      "client_id": "cid",
      "refresh_token": "rt-1",
      "token_url": "http://mock.local/token"
    })";
  }
  ASSERT_EQ(::chmod(cfg_path.c_str(), 0600), 0);

  CloudDriveConfig cfg;
  std::string err;
  ASSERT_EQ(load_cloud_drive_config(cfg_path, &cfg, &err), 0) << err;
  OAuthTokenManager mgr(cfg, cfg_path);

  int calls = 0;
  FakeHttpTransport transport([&](const FakeHttpTransport::RecordedRequest &req,
                                  HttpResponse &resp) {
    calls++;
    EXPECT_EQ(req.method, HttpMethod::kPost);
    EXPECT_NE(req.body.find("refresh_token=rt-1"), std::string::npos);
    resp.status = 200;
    resp.body =
        R"({"access_token":"at-new","expires_in":3600,"refresh_token":"rt-2"})";
    return 0;
  });

  std::string token;
  uint64_t gen = 0;
  ASSERT_EQ(mgr.get_access_token(&transport, &token, &gen), 0);
  EXPECT_EQ(token, "at-new");
  EXPECT_EQ(gen, 1u);
  EXPECT_EQ(calls, 1);

  // Subsequent call uses cache without network traffic.
  ASSERT_EQ(mgr.get_access_token(&transport, &token, &gen), 0);
  EXPECT_EQ(calls, 1);

  // Verify rotated refresh token + cached access token/expiry persisted to
  // config file with mode 0600, so a fresh OAuthTokenManager reuses the cached
  // access token with 0 network refresh calls.
  CloudDriveConfig reloaded;
  ASSERT_EQ(load_cloud_drive_config(cfg_path, &reloaded, &err), 0) << err;
  EXPECT_EQ(reloaded.refresh_token, "rt-2");
  EXPECT_EQ(reloaded.access_token, "at-new");
  EXPECT_GT(reloaded.access_token_expiry, time(nullptr) + 3000);
  struct stat st {};
  ASSERT_EQ(::stat(cfg_path.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600u);

  OAuthTokenManager mgr2(reloaded, cfg_path);
  std::string token2;
  uint64_t gen2 = 0;
  ASSERT_EQ(mgr2.get_access_token(&transport, &token2, &gen2), 0);
  EXPECT_EQ(token2, "at-new");
  EXPECT_EQ(calls, 1);  // Zero extra refresh calls after reload!
}

// ==================== API & Store Protocol Tests (FakeTransport) ====================

TEST(CloudDriveApiTest, GoogleDriveResumableChunkRecoveryAndThrottle) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.upload_chunk_size = 1280 * 1024;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0);
  auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");

  std::string uploaded(3000000, '\0');
  for (size_t i = 0; i < uploaded.size(); i++) {
    uploaded[i] = static_cast<char>('A' + (i % 23));
  }

  int chunk_puts = 0;
  std::string assembled;
  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) {
        if (req.url.find("/upload/drive/v3/files?uploadType=resumable") !=
            std::string::npos) {
          resp.status = 200;
          resp.headers.push_back(
              {"Location", "https://upload.example/session-1"});
          resp.body = "{}";
          return 0;
        }
        if (req.url == "https://upload.example/session-1") {
          std::string cr = header_value(req.headers, "Content-Range");
          if (cr.rfind("bytes */", 0) == 0) {
            resp.status = 308;
            if (!assembled.empty()) {
              resp.headers.push_back(
                  {"Range", "bytes=0-" + std::to_string(assembled.size() - 1)});
            }
            return 0;
          }
          chunk_puts++;
          // Simulate a 429 rate-limit drop on the second chunk attempt.
          if (chunk_puts == 2) {
            resp.status = 429;
            resp.headers.push_back({"Retry-After", "0"});
            return 0;
          }
          assembled.append(req.body);
          if (assembled.size() < uploaded.size()) {
            resp.status = 308;
            resp.headers.push_back(
                {"Range", "bytes=0-" + std::to_string(assembled.size() - 1)});
          } else {
            resp.status = 200;
            resp.body =
                R"({"id":"gd-file-1","name":"big.bin","mimeType":"application/octet-stream","size":"3000000","modifiedTime":"2026-01-01T00:00:00Z","md5Checksum":"abc","parents":["root"]})";
          }
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_google_drive_api(cfg, tokens, std::move(transport));
  static_cast<CloudApiBase *>(api.get())->set_retry_policy({4, 10, 100});

  struct iovec iov {
    const_cast<char *>(uploaded.data()), uploaded.size()
  };
  IovecUploadSource src(&iov, 1);
  DriveItem out;
  ASSERT_EQ(api->upload_new("root", "big.bin", &src, &out), 0);
  EXPECT_EQ(out.id, "gd-file-1");
  EXPECT_EQ(out.size, uploaded.size());
  EXPECT_EQ(assembled, uploaded);
}

TEST(CloudDriveApiTest, OneDriveRedirectNoBearerLeakAndRetryRefresh) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.refresh_token = "rt1";
  cfg.access_token = "stale-token";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.token_url = "https://login.example/token";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0);
  auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");

  bool saw_cdn_auth_header = false;
  bool forced_401 = false;
  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) {
        if (req.url == "https://login.example/token") {
          resp.status = 200;
          resp.body = R"({"access_token":"fresh-token","expires_in":3600})";
          return 0;
        }
        if (req.url.find("/me/drive") != std::string::npos) {
          if (header_value(req.headers, "Authorization") ==
              "Bearer stale-token") {
            forced_401 = true;
            resp.status = 401;
            return 0;
          }
          resp.status = 200;
          resp.body = R"({"id":"drive-biz-1"})";
          return 0;
        }
        if (req.url.find("/drives/drive-biz-1/items/od-1/content") !=
            std::string::npos) {
          resp.status = 302;
          resp.headers.push_back(
              {"Location", "https://cdn.example/preauth?sig=secret"});
          return 0;
        }
        if (req.url == "https://cdn.example/preauth?sig=secret") {
          if (!header_value(req.headers, "Authorization").empty()) {
            saw_cdn_auth_header = true;
          }
          resp.status = 206;
          resp.body = "hello";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_onedrive_api(cfg, tokens, std::move(transport));
  DriveItem item{"od-1", "a.txt", "root", false, 5, {}, "v1"};
  char buf[5] = {};
  struct iovec iov {
    buf, sizeof(buf)
  };
  IovecSink sink(&iov, 1);
  ASSERT_EQ(api->download(item, 0, 5, &sink), 5);
  EXPECT_TRUE(forced_401);
  EXPECT_FALSE(saw_cdn_auth_header);
  EXPECT_EQ(std::string(buf, 5), "hello");
}

TEST(CloudDriveApiTest, BaiduThreeStepUploadAndTokenExpiry) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kBaidu;
  cfg.client_id = "bd-cid";
  cfg.client_secret = "bd-csec";
  cfg.refresh_token = "bd-rt";
  cfg.access_token = "bd-at-1";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.api_base_url = "http://mock.bd";
  cfg.upload_base_url = "http://mock-up.bd";
  cfg.upload_chunk_size = 1024;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
  int list_calls = 0;
  int slice_attempts = 0;
  bool saw_auth_header = false;
  bool saw_cdn_token = false;
  bool saw_baidu_ua = true;
  std::vector<std::string> uploaded_slices;

  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.url.find("http://mock.bd/token") == 0 ||
            req.url.find("https://openapi.baidu.com/oauth/2.0/token") == 0) {
          resp.status = 200;
          resp.body = R"({"access_token":"bd-at-2","expires_in":3600})";
          return 0;
        }
        if (req.url.rfind("http://mock-cdn.bd/", 0) == 0) {
          if (req.url.find("access_token=") != std::string::npos) {
            saw_cdn_token = true;
          }
          if (header_value(req.headers, "User-Agent") != "pan.baidu.com") {
            saw_baidu_ua = false;
          }
          resp.status = 206;
          resp.body = "world";
          return 0;
        }
        if (req.url.rfind("http://mock.bd/dlink", 0) == 0) {
          if (header_value(req.headers, "User-Agent") != "pan.baidu.com") {
            saw_baidu_ua = false;
          }
          EXPECT_NE(req.url.find("access_token=bd-at-2"), std::string::npos);
          resp.status = 302;
          resp.headers.push_back({"Location", "http://mock-cdn.bd/f1"});
          return 0;
        }
        if (!header_value(req.headers, "Authorization").empty()) {
          saw_auth_header = true;
        }
        if (req.url.find("method=list") != std::string::npos) {
          list_calls++;
          if (list_calls == 1) {
            EXPECT_NE(req.url.find("access_token=bd-at-1"), std::string::npos);
            resp.status = 200;
            resp.body = R"({"errno":-6,"errmsg":"Invalid token"})";
            return 0;
          }
          EXPECT_NE(req.url.find("access_token=bd-at-2"), std::string::npos);
          resp.status = 200;
          resp.body = R"({"errno":0,"list":[]})";
          return 0;
        }
        if (req.url.find("method=precreate") != std::string::npos) {
          EXPECT_NE(req.body.find("block_list="), std::string::npos);
          resp.status = 200;
          resp.body =
              R"({"errno":0,"return_type":1,"uploadid":"up-1","block_list":[0,1]})";
          return 0;
        }
        if (req.url.find("/rest/2.0/pcs/superfile2") != std::string::npos) {
          slice_attempts++;
          if (slice_attempts == 1) {
            resp.status = 200;
            resp.body = R"({"errno":31034,"errmsg":"rate limit"})";
            return 0;
          }
          size_t hdr_end = req.body.find("\r\n\r\n");
          size_t tail = req.body.rfind("\r\n--");
          EXPECT_NE(hdr_end, std::string::npos);
          EXPECT_GT(tail, hdr_end + 4);
          if (hdr_end == std::string::npos || tail == std::string::npos ||
              tail <= hdr_end + 4) {
            resp.status = 400;
            return 0;
          }
          uploaded_slices.push_back(
              req.body.substr(hdr_end + 4, tail - (hdr_end + 4)));
          resp.status = 200;
          resp.body = R"({"errno":0})";
          return 0;
        }
        if (req.url.find("method=create") != std::string::npos) {
          EXPECT_NE(req.body.find("uploadid=up-1"), std::string::npos);
          resp.status = 200;
          resp.body =
              R"({"errno":0,"fs_id":7788,"path":"/test.bin","size":1500,"mtime":1700000000,"isdir":0,"md5":"deadbeef"})";
          return 0;
        }
        if (req.url.find("method=filemetas") != std::string::npos) {
          if (header_value(req.headers, "User-Agent") != "pan.baidu.com") {
            saw_baidu_ua = false;
          }
          resp.status = 200;
          resp.body =
              R"({"errno":0,"list":[{"fs_id":7788,"dlink":"http://mock.bd/dlink?fid=7788"}]})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  // Override token_url in cfg so forced refresh goes to fake transport.
  cfg.token_url = "http://mock.bd/token";
  tokens = std::make_shared<OAuthTokenManager>(cfg, "");
  auto api = new_baidu_drive_api(cfg, tokens, std::move(transport));
  static_cast<CloudApiBase *>(api.get())->set_retry_policy(
      RetryPolicy{4, 1, 10});

  std::vector<DriveItem> items;
  std::string tok;
  ASSERT_EQ(api->list_children("/", &items, &tok), 0);
  EXPECT_EQ(list_calls, 2);
  EXPECT_FALSE(saw_auth_header);

  std::string payload(1500, '\0');
  for (size_t i = 0; i < payload.size(); i++) {
    payload[i] = static_cast<char>('a' + (i % 26));
  }
  struct iovec up_iov {
    payload.data(), payload.size()
  };
  IovecUploadSource up_src(&up_iov, 1);
  DriveItem created;
  ASSERT_EQ(api->upload_new("/", "test.bin", &up_src, &created), 0);
  EXPECT_EQ(created.fs_id, 7788u);
  EXPECT_EQ(created.id, "/test.bin");
  EXPECT_EQ(slice_attempts, 3);  // 1 rate-limited + 2 slices
  ASSERT_EQ(uploaded_slices.size(), 2u);
  EXPECT_EQ(uploaded_slices[0] + uploaded_slices[1], payload);

  char dl_buf[5] = {};
  struct iovec dl_iov {
    dl_buf, sizeof(dl_buf)
  };
  IovecSink dl_sink(&dl_iov, 1);
  ASSERT_EQ(api->download(created, 5, 5, &dl_sink), 5);
  EXPECT_EQ(std::string(dl_buf, 5), "world");
  EXPECT_FALSE(saw_cdn_token);
  EXPECT_TRUE(saw_baidu_ua);
}

// ==================== End-to-End Loopback Mock HTTP Server + OssFs ====================


TEST(CloudDriveMockServerTest, EndToEndGoogleDrive) {
  INIT_PHOTON();
  TempDirGuard staging("cd_gd_e2e");

  MockCloudHttpServer server(Provider::kGoogleDrive);
  server.add_node({"id111111111111", "dup.txt", "root-id", false, false,
                   "first-payload", "v1"});
  server.add_node({"id222222222222", "dup.txt", "root-id", false, false,
                   "second-payload", "v2"});
  std::string base_content(32768, 'A');
  server.add_node({"id-rw", "patch.bin", "root-id", false, false, base_content,
                   "v3"});
  std::string large_content(256 * 1024 + 123, '\0');
  for (size_t i = 0; i < large_content.size(); i++) {
    large_content[i] = static_cast<char>('A' + (i % 26));
  }
  server.add_node({"id-range", "range.bin", "root-id", false, false,
                   large_content, "v4"});
  uint16_t port = server.start();
  ASSERT_NE(port, 0);

  // 1. Duplicate same-named files: list, read distinct contents, verify across
  //    a second mount (remount stability).
  std::string d1 = "dup~id1111111111.txt";
  std::string d2 = "dup~id2222222222.txt";
  {
    auto m = mount_cloud_fs(Provider::kGoogleDrive, port, staging.path(),
                          1280 * 1024, {}, true, /*fast_retry=*/true);
    auto entries = list_fs_dir(m->fs.get(), kMountPointNodeId);
    EXPECT_NE(std::find(entries.begin(), entries.end(), d1), entries.end());
    EXPECT_NE(std::find(entries.begin(), entries.end(), d2), entries.end());
  }
  // Remount and look up disambiguated names directly without readdir.
  auto m = mount_cloud_fs(Provider::kGoogleDrive, port, staging.path(),
                          1280 * 1024, {}, true, /*fast_retry=*/true);
  uint64_t nid1 = 0, nid2 = 0;
  struct stat st1 {}, st2 {};
  ASSERT_EQ(m->fs->lookup(kMountPointNodeId, d1, &nid1, &st1), 0);
  ASSERT_EQ(m->fs->lookup(kMountPointNodeId, d2, &nid2, &st2), 0);
  EXPECT_EQ(read_fs_file(m->fs.get(), nid1, st1.st_size), "first-payload");
  EXPECT_EQ(read_fs_file(m->fs.get(), nid2, st2.st_size), "second-payload");

  // 1b. Large file range reads (start, middle, end) + remote rename/move while
  //     a file handle remains open.
  uint64_t rgnid = 0;
  struct stat rgst {};
  ASSERT_EQ(m->fs->lookup(kMountPointNodeId, "range.bin", &rgnid, &rgst), 0);
  void *rgfh = nullptr;
  bool rgkeep = false;
  ASSERT_EQ(m->fs->open(rgnid, O_RDONLY, &rgfh, &rgkeep), 0);
  EXPECT_EQ(read_fs_range_open(m->fs.get(), rgnid, rgfh, 0, 4096),
            large_content.substr(0, 4096));
  EXPECT_EQ(read_fs_range_open(m->fs.get(), rgnid, rgfh, 128 * 1024, 4096),
            large_content.substr(128 * 1024, 4096));
  EXPECT_EQ(read_fs_range_open(m->fs.get(), rgnid, rgfh,
                               large_content.size() - 1024, 1024),
            large_content.substr(large_content.size() - 1024));
  // Remote client renames range.bin -> range_moved.bin; open handle still reads
  // by immutable ID, while readdir refreshes cache and drops old name.
  server.move_node("id-range", "root-id", "range_moved.bin");
  EXPECT_EQ(read_fs_range_open(m->fs.get(), rgnid, rgfh, 65536, 4096),
            large_content.substr(65536, 4096));
  EXPECT_EQ(m->fs->release(rgnid, rgfh), 0);
  auto post_move = list_fs_dir(m->fs.get(), kMountPointNodeId);
  EXPECT_EQ(std::find(post_move.begin(), post_move.end(), "range.bin"),
            post_move.end());
  EXPECT_NE(std::find(post_move.begin(), post_move.end(), "range_moved.bin"),
            post_move.end());
  uint64_t vanished_nid = 0;
  struct stat vanished_st {};
  EXPECT_EQ(m->fs->lookup(kMountPointNodeId, "range.bin", &vanished_nid,
                          &vanished_st),
            -ENOENT);

  // 2. Partial 4 KiB overwrite in the middle of an existing file.
  uint64_t rwnid = 0;
  struct stat rwst {};
  ASSERT_EQ(m->fs->lookup(kMountPointNodeId, "patch.bin", &rwnid, &rwst), 0);
  void *rwfh = nullptr;
  bool keep = false;
  ASSERT_EQ(m->fs->open(rwnid, O_RDWR, &rwfh, &keep), 0);
  std::string patch(4096, 'Z');
  ASSERT_EQ(m->fs->write(rwnid, rwfh, patch.data(), patch.size(), 8192),
            static_cast<ssize_t>(patch.size()));
  ASSERT_EQ(m->fs->fsync(rwnid, rwfh, false), 0);
  ASSERT_EQ(m->fs->release(rwnid, rwfh), 0);

  std::string expected = base_content;
  expected.replace(8192, 4096, patch);
  EXPECT_EQ(server.get_node_data("id-rw"), expected);

  // 2b. Concurrent remote modification: another client updates patch.bin after
  //     we open it; our fsync must return -ESTALE and must not overwrite.
  ASSERT_EQ(m->fs->lookup(kMountPointNodeId, "patch.bin", &rwnid, &rwst), 0);
  void *cfh_conflict = nullptr;
  ASSERT_EQ(m->fs->open(rwnid, O_RDWR, &cfh_conflict, &keep), 0);
  std::string local_edit(4096, 'X');
  ASSERT_EQ(
      m->fs->write(rwnid, cfh_conflict, local_edit.data(), local_edit.size(), 0),
      static_cast<ssize_t>(local_edit.size()));
  std::string remote_winner(32768, 'R');
  server.update_node_content("id-rw", remote_winner, "v-remote-winner");
  EXPECT_EQ(m->fs->fsync(rwnid, cfh_conflict, false), -ESTALE);
  EXPECT_EQ(server.get_node_data("id-rw"), remote_winner);
  EXPECT_EQ(m->fs->release(rwnid, cfh_conflict), -ESTALE);
  EXPECT_EQ(server.get_node_data("id-rw"), remote_winner);

  // 3. Upload failure on fsync returns error and keeps dirty staging data so a
  //    retry succeeds without creating duplicate remote files.
  uint64_t cnid = 0;
  struct stat cst {};
  void *cfh = nullptr;
  ASSERT_EQ(m->fs->creat(kMountPointNodeId, "retry.txt", O_WRONLY | O_CREAT,
                         0644, 0, 0, 0, &cnid, &cst, &cfh),
            0);
  ASSERT_EQ(m->fs->write(cnid, cfh, "durable-data", 12, 0), 12);
  // Exhaust retries on fsync so fsync reports an error, while staging data
  // stays intact for a subsequent retry without duplicate remote files.
  server.set_fail_uploads(10);
  EXPECT_LT(m->fs->fsync(cnid, cfh, false), 0);
  server.set_fail_uploads(0);
  EXPECT_EQ(server.count_nodes_named("root-id", "retry.txt"), 0);
  ASSERT_EQ(m->fs->fsync(cnid, cfh, false), 0);
  ASSERT_EQ(m->fs->release(cnid, cfh), 0);
  EXPECT_EQ(server.count_nodes_named("root-id", "retry.txt"), 1);

  // 4. Mkdir + editor temp-file replace + atomic directory rename + cleanup.
  uint64_t dir_nid = 0;
  struct stat dir_st {};
  ASSERT_EQ(m->fs->mkdir(kMountPointNodeId, "sub", 0755, 0, 0, 0, &dir_nid,
                         &dir_st),
            0);
  uint64_t tmp_nid = 0;
  void *tfh = nullptr;
  ASSERT_EQ(m->fs->creat(dir_nid, "target.tmp", O_WRONLY | O_CREAT, 0644, 0, 0,
                         0, &tmp_nid, &cst, &tfh),
            0);
  ASSERT_EQ(m->fs->write(tmp_nid, tfh, "v2-body", 7, 0), 7);
  ASSERT_EQ(m->fs->release(tmp_nid, tfh), 0);
  ASSERT_EQ(m->fs->rename(dir_nid, "target.tmp", dir_nid, "target", 0), 0);
  ASSERT_EQ(
      m->fs->rename(kMountPointNodeId, "sub", kMountPointNodeId, "sub2", 0), 0);

  uint64_t tn = 0;
  struct stat tst {};
  ASSERT_EQ(m->fs->lookup(dir_nid, "target", &tn, &tst), 0);
  EXPECT_EQ(read_fs_file(m->fs.get(), tn, tst.st_size), "v2-body");

  EXPECT_EQ(m->fs->rmdir(kMountPointNodeId, "sub2"), -ENOTEMPTY);
  ASSERT_EQ(m->fs->unlink(dir_nid, "target"), 0);
  ASSERT_EQ(m->fs->rmdir(kMountPointNodeId, "sub2"), 0);
}

TEST(CloudDriveMockServerTest, EndToEndOneDrive) {
  INIT_PHOTON();
  TempDirGuard staging("cd_od_e2e");

  MockCloudHttpServer server(Provider::kOneDrive);
  server.add_node({"od-a", "a.txt", "root-id", false, false, "alpha", "v1"});
  server.add_node({"od-b", "b.txt", "root-id", false, false, "beta", "v1"});
  server.add_node({"od-c", "c.txt", "root-id", false, false, "gamma", "v1"});
  std::string od_base(32768, 'M');
  server.add_node(
      {"od-rw", "od_patch.bin", "root-id", false, false, od_base, "v1"});
  uint16_t port = server.start();
  ASSERT_NE(port, 0);

  auto m = mount_cloud_fs(Provider::kOneDrive, port, staging.path(),
                          1280 * 1024, {}, true, /*fast_retry=*/true);
  auto entries = list_fs_dir(m->fs.get(), kMountPointNodeId);
  ASSERT_EQ(entries.size(), 4u);

  // Create and write a multi-chunk (> 4 MB) file via createUploadSession.
  std::string big(4 * 1024 * 1024 + 512, '\0');
  for (size_t i = 0; i < big.size(); i++) {
    big[i] = static_cast<char>('0' + (i % 10));
  }
  uint64_t bnid = 0;
  struct stat bst {};
  void *bfh = nullptr;
  ASSERT_EQ(m->fs->creat(kMountPointNodeId, "large.bin", O_RDWR | O_CREAT, 0644,
                         0, 0, 0, &bnid, &bst, &bfh),
            0);
  size_t off = 0;
  while (off < big.size()) {
    size_t n = std::min<size_t>(1024 * 1024, big.size() - off);
    ASSERT_EQ(m->fs->write(bnid, bfh, big.data() + off, n, off),
              static_cast<ssize_t>(n));
    off += n;
  }
  ASSERT_EQ(m->fs->fsync(bnid, bfh, false), 0);
  ASSERT_EQ(m->fs->release(bnid, bfh), 0);

  ASSERT_EQ(m->fs->getattr(bnid, &bst), 0);
  EXPECT_EQ(static_cast<size_t>(bst.st_size), big.size());
  // Range reads at start, middle, and end + remote rename while handle is open.
  void *lrfh = nullptr;
  bool lkeep = false;
  ASSERT_EQ(m->fs->open(bnid, O_RDONLY, &lrfh, &lkeep), 0);
  EXPECT_EQ(read_fs_range_open(m->fs.get(), bnid, lrfh, 0, 4096),
            big.substr(0, 4096));
  EXPECT_EQ(read_fs_range_open(m->fs.get(), bnid, lrfh, 2 * 1024 * 1024, 4096),
            big.substr(2 * 1024 * 1024, 4096));
  EXPECT_EQ(read_fs_range_open(m->fs.get(), bnid, lrfh, big.size() - 512, 512),
            big.substr(big.size() - 512));
  EXPECT_EQ(m->fs->release(bnid, lrfh), 0);
  EXPECT_EQ(read_fs_file(m->fs.get(), bnid, bst.st_size), big);

  // 4 KiB middle overwrite + concurrent modification conflict check.
  uint64_t rwnid = 0;
  struct stat rwst {};
  ASSERT_EQ(m->fs->lookup(kMountPointNodeId, "od_patch.bin", &rwnid, &rwst), 0);
  void *rwfh = nullptr;
  bool keep = false;
  ASSERT_EQ(m->fs->open(rwnid, O_RDWR, &rwfh, &keep), 0);
  std::string od_patch(4096, 'W');
  ASSERT_EQ(m->fs->write(rwnid, rwfh, od_patch.data(), od_patch.size(), 4096),
            static_cast<ssize_t>(od_patch.size()));
  ASSERT_EQ(m->fs->fsync(rwnid, rwfh, false), 0);
  ASSERT_EQ(m->fs->release(rwnid, rwfh), 0);
  std::string od_expected = od_base;
  od_expected.replace(4096, 4096, od_patch);
  EXPECT_EQ(server.get_node_data("od-rw"), od_expected);

  ASSERT_EQ(m->fs->lookup(kMountPointNodeId, "od_patch.bin", &rwnid, &rwst), 0);
  void *cfh_conflict = nullptr;
  ASSERT_EQ(m->fs->open(rwnid, O_RDWR, &cfh_conflict, &keep), 0);
  ASSERT_EQ(m->fs->write(rwnid, cfh_conflict, "LOCAL", 5, 0), 5);
  std::string od_winner(32768, 'K');
  server.update_node_content("od-rw", od_winner, "v-od-winner");
  EXPECT_EQ(m->fs->fsync(rwnid, cfh_conflict, false), -ESTALE);
  EXPECT_EQ(server.get_node_data("od-rw"), od_winner);
  EXPECT_EQ(m->fs->release(rwnid, cfh_conflict), -ESTALE);

  // Upload failure on fsync returns error, preserves dirty data, and retry
  // succeeds without creating duplicate remote files.
  uint64_t rnid = 0;
  struct stat rst {};
  void *rfh = nullptr;
  ASSERT_EQ(m->fs->creat(kMountPointNodeId, "od_retry.txt", O_WRONLY | O_CREAT,
                         0644, 0, 0, 0, &rnid, &rst, &rfh),
            0);
  ASSERT_EQ(m->fs->write(rnid, rfh, "od-durable", 10, 0), 10);
  server.set_fail_uploads(10);
  EXPECT_LT(m->fs->fsync(rnid, rfh, false), 0);
  server.set_fail_uploads(0);
  EXPECT_EQ(server.count_nodes_named("root-id", "od_retry.txt"), 0);
  ASSERT_EQ(m->fs->fsync(rnid, rfh, false), 0);
  ASSERT_EQ(m->fs->release(rnid, rfh), 0);
  EXPECT_EQ(server.count_nodes_named("root-id", "od_retry.txt"), 1);

  // Truncate via setattr.
  struct stat trunc_st {};
  trunc_st.st_size = 1024;
  ASSERT_EQ(m->fs->setattr(bnid, &trunc_st, FUSE_SET_ATTR_SIZE), 0);
  EXPECT_EQ(trunc_st.st_size, 1024);
  EXPECT_EQ(read_fs_file(m->fs.get(), bnid, 1024), big.substr(0, 1024));

  // Atomic dir rename + remote move cache refresh + cleanup.
  uint64_t dnid = 0;
  struct stat dst {};
  ASSERT_EQ(m->fs->mkdir(kMountPointNodeId, "folder", 0755, 0, 0, 0, &dnid,
                         &dst),
            0);
  ASSERT_EQ(m->fs->rename(kMountPointNodeId, "large.bin", dnid, "moved.bin", 0),
            0);
  ASSERT_EQ(
      m->fs->rename(kMountPointNodeId, "folder", kMountPointNodeId, "folder2",
                    0),
      0);
  // Remote rename of od-a -> a_remote.txt updates cache after readdir.
  server.move_node("od-a", "root-id", "a_remote.txt");
  auto refreshed = list_fs_dir(m->fs.get(), kMountPointNodeId);
  EXPECT_EQ(std::find(refreshed.begin(), refreshed.end(), "a.txt"),
            refreshed.end());
  EXPECT_NE(std::find(refreshed.begin(), refreshed.end(), "a_remote.txt"),
            refreshed.end());
  uint64_t old_anid = 0;
  struct stat old_ast {};
  EXPECT_EQ(m->fs->lookup(kMountPointNodeId, "a.txt", &old_anid, &old_ast),
            -ENOENT);

  ASSERT_EQ(m->fs->unlink(dnid, "moved.bin"), 0);
  ASSERT_EQ(m->fs->rmdir(kMountPointNodeId, "folder2"), 0);
}

TEST(CloudDriveMockServerTest, EndToEndBaidu) {
  INIT_PHOTON();
  TempDirGuard staging("cd_bd_e2e");

  MockCloudHttpServer server(Provider::kBaidu);
  server.add_node({"/a.txt", "a.txt", "/", false, false, "alpha", "m1",
                   "2026-01-01T00:00:00Z", 101});
  server.add_node({"/b.txt", "b.txt", "/", false, false, "beta", "m2",
                   "2026-01-01T00:00:00Z", 102});
  std::string base_content(32768, 'B');
  server.add_node({"/patch.bin", "patch.bin", "/", false, false, base_content,
                   "m3", "2026-01-01T00:00:00Z", 103});
  uint16_t port = server.start();
  ASSERT_NE(port, 0);

  auto m = mount_cloud_fs(Provider::kBaidu, port, staging.path(), 1024 * 1024,
                          {}, true, /*fast_retry=*/true);
  auto entries = list_fs_dir(m->fs.get(), kMountPointNodeId);
  ASSERT_EQ(entries.size(), 3u);

  // 1. Read existing file via filemetas -> dlink -> 302 -> CDN Range.
  uint64_t anid = 0;
  struct stat ast {};
  ASSERT_EQ(m->fs->lookup(kMountPointNodeId, "a.txt", &anid, &ast), 0);
  EXPECT_EQ(read_fs_file(m->fs.get(), anid, ast.st_size), "alpha");

  // 2. Partial 4 KiB overwrite inside existing file.
  uint64_t rwnid = 0;
  struct stat rwst {};
  ASSERT_EQ(m->fs->lookup(kMountPointNodeId, "patch.bin", &rwnid, &rwst), 0);
  void *rwfh = nullptr;
  bool keep = false;
  ASSERT_EQ(m->fs->open(rwnid, O_RDWR, &rwfh, &keep), 0);
  std::string patch(4096, 'Q');
  ASSERT_EQ(m->fs->write(rwnid, rwfh, patch.data(), patch.size(), 4096),
            static_cast<ssize_t>(patch.size()));
  ASSERT_EQ(m->fs->fsync(rwnid, rwfh, false), 0);
  ASSERT_EQ(m->fs->release(rwnid, rwfh), 0);
  std::string expected = base_content;
  expected.replace(4096, 4096, patch);
  EXPECT_EQ(server.get_node_data("/patch.bin"), expected);

  // 3. Multi-slice (> 1 MiB chunk) upload + retry durability on fsync failure.
  std::string big(1024 * 1024 + 777, '\0');
  for (size_t i = 0; i < big.size(); i++) {
    big[i] = static_cast<char>('0' + (i % 10));
  }
  uint64_t bnid = 0;
  struct stat bst {};
  void *bfh = nullptr;
  ASSERT_EQ(m->fs->creat(kMountPointNodeId, "big.bin", O_RDWR | O_CREAT, 0644,
                         0, 0, 0, &bnid, &bst, &bfh),
            0);
  ASSERT_EQ(m->fs->write(bnid, bfh, big.data(), big.size(), 0),
            static_cast<ssize_t>(big.size()));
  server.set_fail_uploads(10);
  EXPECT_LT(m->fs->fsync(bnid, bfh, false), 0);
  server.set_fail_uploads(0);
  EXPECT_EQ(server.count_nodes_named("/", "big.bin"), 0);
  ASSERT_EQ(m->fs->fsync(bnid, bfh, false), 0);
  ASSERT_EQ(m->fs->release(bnid, bfh), 0);
  EXPECT_EQ(server.count_nodes_named("/", "big.bin"), 1);

  ASSERT_EQ(m->fs->getattr(bnid, &bst), 0);
  EXPECT_EQ(static_cast<size_t>(bst.st_size), big.size());
  EXPECT_EQ(read_fs_file(m->fs.get(), bnid, bst.st_size), big);

  // 4. Mkdir + move file + rename directory (descendant IDs change on Baidu)
  //    + verify read inside renamed directory + cleanup.
  uint64_t dnid = 0;
  struct stat dst {};
  ASSERT_EQ(m->fs->mkdir(kMountPointNodeId, "sub", 0755, 0, 0, 0, &dnid, &dst),
            0);
  ASSERT_EQ(m->fs->rename(kMountPointNodeId, "big.bin", dnid, "moved.bin", 0),
            0);
  ASSERT_EQ(m->fs->rename(kMountPointNodeId, "sub", kMountPointNodeId, "sub2",
                          0),
            0);

  uint64_t mnid = 0;
  struct stat mst {};
  ASSERT_EQ(m->fs->lookup(dnid, "moved.bin", &mnid, &mst), 0);
  EXPECT_EQ(read_fs_file(m->fs.get(), mnid, mst.st_size), big);

  EXPECT_EQ(m->fs->rmdir(kMountPointNodeId, "sub2"), -ENOTEMPTY);
  ASSERT_EQ(m->fs->unlink(dnid, "moved.bin"), 0);
  ASSERT_EQ(m->fs->rmdir(kMountPointNodeId, "sub2"), 0);
}

TEST(CloudDriveAuthorizeTest, PkceRfc7636Vector) {
  EXPECT_EQ(
      pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  std::string a = random_base64url(32);
  std::string b = random_base64url(32);
  EXPECT_EQ(a.size(), 43u);
  EXPECT_EQ(b.size(), 43u);
  EXPECT_NE(a, b);
  EXPECT_EQ(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
}

TEST(CloudDriveAuthorizeTest, ResolveParamsRcloneEnvVars) {
  std::map<std::string, std::string> env = {
      {"RCLONE_ONEDRIVE_CLIENT_ID", "od-cid"},
      {"RCLONE_ONEDRIVE_ACCESS_SCOPES", "Files.ReadWrite offline_access"},
      {"RCLONE_ONEDRIVE_DISABLE_SITE_PERMISSION", "true"},
      {"RCLONE_ONEDRIVE_REGION", "cn"},
      {"RCLONE_ONEDRIVE_TENANT", "organizations"},
      {"RCLONE_DRIVE_CLIENT_ID", "gd-cid"},
      {"RCLONE_DRIVE_CLIENT_SECRET", "gd-sec"},
      {"RCLONE_DRIVE_SCOPE", "drive.file,drive.readonly"},
  };
  auto getenv_fn = [&](const char *k) -> const char * {
    auto it = env.find(k);
    return it == env.end() ? nullptr : it->second.c_str();
  };

  AuthorizeOptions od_opts;
  od_opts.backend = "onedrive";
  ResolvedAuthorizeParams od_res;
  std::string err;
  ASSERT_EQ(resolve_authorize_params(od_opts, &od_res, &err, getenv_fn), 0)
      << err;
  EXPECT_EQ(od_res.provider, Provider::kOneDrive);
  EXPECT_EQ(od_res.client_id, "od-cid");
  EXPECT_TRUE(od_res.client_secret.empty());
  EXPECT_EQ(od_res.scope, "Files.ReadWrite offline_access");
  EXPECT_EQ(od_res.auth_url,
            "https://login.chinacloudapi.cn/organizations/oauth2/v2.0/authorize");
  EXPECT_EQ(od_res.token_url,
            "https://login.chinacloudapi.cn/organizations/oauth2/v2.0/token");
  EXPECT_EQ(od_res.api_base_url, "https://microsoftgraph.chinacloudapi.cn/v1.0");
  EXPECT_EQ(od_res.redirect_uri, "http://localhost:53682/");

  // Default scopes with DISABLE_SITE_PERMISSION=true drops Sites.Read.All.
  env.erase("RCLONE_ONEDRIVE_ACCESS_SCOPES");
  ASSERT_EQ(resolve_authorize_params(od_opts, &od_res, &err, getenv_fn), 0);
  EXPECT_EQ(od_res.scope,
            "Files.Read Files.ReadWrite Files.Read.All Files.ReadWrite.All "
            "offline_access");

  // Google Drive via rclone "drive" backend name & shorthand scopes.
  AuthorizeOptions gd_opts;
  gd_opts.backend = "drive";
  ResolvedAuthorizeParams gd_res;
  ASSERT_EQ(resolve_authorize_params(gd_opts, &gd_res, &err, getenv_fn), 0)
      << err;
  EXPECT_EQ(gd_res.provider, Provider::kGoogleDrive);
  EXPECT_EQ(gd_res.client_id, "gd-cid");
  EXPECT_EQ(gd_res.client_secret, "gd-sec");
  EXPECT_EQ(gd_res.scope,
            "https://www.googleapis.com/auth/drive.file "
            "https://www.googleapis.com/auth/drive.readonly");
  EXPECT_EQ(gd_res.redirect_uri, "http://127.0.0.1:53682/");

  // Missing client_id fails cleanly.
  env.clear();
  EXPECT_EQ(resolve_authorize_params(od_opts, &od_res, &err, getenv_fn), -EINVAL);
}

TEST(CloudDriveAuthorizeTest, BuildAuthUrlAndCallbackParser) {
  ResolvedAuthorizeParams p;
  p.provider = Provider::kOneDrive;
  p.client_id = "cid-1";
  p.redirect_uri = "http://localhost:53682/";
  p.scope = "Files.ReadWrite offline_access";
  p.auth_url = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize";

  std::string url = build_authorize_url(p, "st+1", "ch_abc");
  EXPECT_NE(url.find("client_id=cid-1"), std::string::npos);
  EXPECT_NE(url.find("redirect_uri=http%3A%2F%2Flocalhost%3A53682%2F"),
            std::string::npos);
  EXPECT_NE(url.find("scope=Files.ReadWrite%20offline_access"),
            std::string::npos);
  EXPECT_NE(url.find("state=st%2B1"), std::string::npos);
  EXPECT_NE(url.find("code_challenge=ch_abc&code_challenge_method=S256"),
            std::string::npos);
  EXPECT_NE(url.find("response_mode=query"), std::string::npos);

  std::string code, err;
  ASSERT_EQ(parse_oauth_callback_input(
                "http://localhost:53682/?code=M.R3_code%2F1&state=st%2B1",
                "st+1", &code, &err),
            0);
  EXPECT_EQ(code, "M.R3_code/1");

  // State mismatch rejected.
  EXPECT_EQ(parse_oauth_callback_input(
                "/?code=abc&state=wrong", "st+1", &code, &err),
            -EACCES);

  // Error query handled cleanly.
  EXPECT_EQ(parse_oauth_callback_input(
                "/?error=access_denied&error_description=User%20cancelled",
                "st+1", &code, &err),
            -EACCES);
  EXPECT_NE(err.find("access_denied"), std::string::npos);

  // Raw code fallback.
  ASSERT_EQ(parse_oauth_callback_input("raw-auth-code", "", &code, &err), 0);
  EXPECT_EQ(code, "raw-auth-code");
}


TEST(CloudDriveAuthorizeTest, ExchangeCodeAndConfigRoundtrip) {
  INIT_PHOTON();
  TempDirGuard tmp("cd_auth_rt");
  MockOAuthServer srv;
  uint16_t port = srv.start();
  ASSERT_NE(port, 0);

  ResolvedAuthorizeParams params;
  params.provider = Provider::kOneDrive;
  params.client_id = "od-cid";
  params.scope = "Files.ReadWrite offline_access";
  params.redirect_uri = "http://localhost:53682/";
  params.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
  params.api_base_url = "http://127.0.0.1:" + std::to_string(port);

  PhotonTransportOptions topts;
  topts.verify_peer = false;
  PhotonHttpTransport transport(topts);

  OAuthTokenResult tok;
  std::string err;
  ASSERT_EQ(exchange_authorization_code(&transport, params, "code-abc",
                                        "verifier-123", &tok, &err),
            0)
      << err;
  EXPECT_EQ(tok.access_token, "at-xyz");
  EXPECT_EQ(tok.refresh_token, "rt-xyz");
  EXPECT_NE(srv.last_token_body.find("code_verifier=verifier-123"),
            std::string::npos);
  EXPECT_NE(srv.last_token_body.find("scope=Files.ReadWrite%20offline_access"),
            std::string::npos);
  EXPECT_EQ(srv.last_token_body.find("client_secret="), std::string::npos);

  ASSERT_EQ(fetch_onedrive_drive_info(&transport, params.api_base_url,
                                      tok.access_token, &tok.drive_id,
                                      &tok.drive_type, &err),
            0);
  EXPECT_EQ(tok.drive_id, "drv-999");

  // rclone-formatted token JSON parses seamlessly inside CloudDriveConfig!
  std::string rclone_tok = format_rclone_token_json(tok);
  std::string rclone_wrapped =
      "{\"provider\":\"onedrive\",\"client_id\":\"od-cid\",\"token\":" +
      rclone_tok + "}";
  CloudDriveConfig parsed_rclone;
  ASSERT_EQ(parse_cloud_drive_config(rclone_wrapped, &parsed_rclone, &err), 0)
      << err;
  EXPECT_EQ(parsed_rclone.refresh_token, "rt-xyz");
  EXPECT_EQ(parsed_rclone.access_token, "at-xyz");

  // Complete ossfs2 config writes with mode 0600 and reloads cleanly.
  AuthorizeOptions opts;
  opts.tls_verify = false;
  CloudDriveConfig built = build_ossfs_config_from_token(params, opts, tok);
  std::string out_path = tmp.path() + "/onedrive.json";
  ASSERT_EQ(write_secret_file_atomic(out_path, built.to_json(), &err), 0)
      << err;
  struct stat st {};
  ASSERT_EQ(::stat(out_path.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600u);

  CloudDriveConfig reloaded;
  ASSERT_EQ(load_cloud_drive_config(out_path, &reloaded, &err), 0) << err;
  EXPECT_EQ(reloaded.provider, Provider::kOneDrive);
  EXPECT_EQ(reloaded.refresh_token, "rt-xyz");
  EXPECT_EQ(reloaded.scope, "Files.ReadWrite offline_access");
  EXPECT_EQ(reloaded.drive_id, "drv-999");

  // Google Drive token exchange includes client_secret and code_verifier.
  ResolvedAuthorizeParams gparams;
  gparams.provider = Provider::kGoogleDrive;
  gparams.client_id = "gd-cid";
  gparams.client_secret = "gd-sec";
  gparams.scope = "https://www.googleapis.com/auth/drive";
  gparams.redirect_uri = "http://127.0.0.1:53682/";
  gparams.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
  gparams.api_base_url = "https://www.googleapis.com/drive/v3";
  gparams.upload_base_url = "https://www.googleapis.com/upload/drive/v3";

  OAuthTokenResult gtok;
  ASSERT_EQ(exchange_authorization_code(&transport, gparams, "gd-code",
                                        "gd-verifier", &gtok, &err),
            0)
      << err;
  EXPECT_NE(srv.last_token_body.find("client_secret=gd-sec"),
            std::string::npos);
  EXPECT_NE(srv.last_token_body.find("code_verifier=gd-verifier"),
            std::string::npos);
  CloudDriveConfig gd_cfg =
      build_ossfs_config_from_token(gparams, opts, gtok);
  std::string gd_path = tmp.path() + "/gdrive.json";
  ASSERT_EQ(write_secret_file_atomic(gd_path, gd_cfg.to_json(), &err), 0)
      << err;
  CloudDriveConfig gd_reloaded;
  ASSERT_EQ(load_cloud_drive_config(gd_path, &gd_reloaded, &err), 0) << err;
  EXPECT_EQ(gd_reloaded.provider, Provider::kGoogleDrive);
  EXPECT_EQ(gd_reloaded.client_secret, "gd-sec");
  EXPECT_EQ(gd_reloaded.refresh_token, "rt-xyz");
}

TEST(CloudDriveAuthorizeTest, OneDriveDeviceCodeFlow) {
  INIT_PHOTON();
  MockOAuthServer srv;
  uint16_t port = srv.start();
  ASSERT_NE(port, 0);

  ResolvedAuthorizeParams params;
  params.provider = Provider::kOneDrive;
  params.client_id = "od-cid";
  params.scope = "Files.ReadWrite offline_access";
  params.device_code_url =
      "http://127.0.0.1:" + std::to_string(port) + "/devicecode";
  params.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";

  PhotonTransportOptions topts;
  topts.verify_peer = false;
  PhotonHttpTransport transport(topts);

  std::string got_user_code;
  OAuthTokenResult tok;
  std::string err;
  ASSERT_EQ(
      run_device_code_flow(
          &transport, params, 10,
          [&](std::string_view uc, std::string_view, std::string_view) {
            got_user_code = std::string(uc);
          },
          &tok, &err, 10),
      0)
      << err;
  EXPECT_EQ(got_user_code, "ABCD-1234");
  EXPECT_EQ(tok.access_token, "at-xyz");
  EXPECT_EQ(tok.refresh_token, "rt-xyz");
  EXPECT_EQ(srv.device_polls, 3);
}

TEST(CloudDriveAuthorizeTest, BaiduResolveAndDeviceCodeFlow) {
  INIT_PHOTON();
  TempDirGuard tmp("cd_bd_auth");

  std::map<std::string, std::string> env = {
      {"OSSFS2_BAIDU_CLIENT_ID", "bd-ak"},
      {"OSSFS2_BAIDU_CLIENT_SECRET", "bd-sk"},
  };
  auto getenv_fn = [&](const char *k) -> const char * {
    auto it = env.find(k);
    return it == env.end() ? nullptr : it->second.c_str();
  };

  AuthorizeOptions opts;
  opts.backend = "baidu";
  opts.flow = AuthorizeFlow::kManual;
  ResolvedAuthorizeParams params;
  std::string err;
  ASSERT_EQ(resolve_authorize_params(opts, &params, &err, getenv_fn), 0) << err;
  EXPECT_EQ(params.provider, Provider::kBaidu);
  EXPECT_EQ(params.scope, "basic,netdisk");
  EXPECT_EQ(params.redirect_uri, "oob");
  EXPECT_FALSE(params.use_pkce);

  std::string auth_url = build_authorize_url(params, "st-bd", "");
  EXPECT_NE(auth_url.find("redirect_uri=oob"), std::string::npos);
  EXPECT_EQ(auth_url.find("code_challenge="), std::string::npos);

  MockOAuthServer srv;
  uint16_t port = srv.start();
  ASSERT_NE(port, 0);
  params.device_code_url =
      "http://127.0.0.1:" + std::to_string(port) + "/devicecode";
  params.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";

  PhotonTransportOptions topts;
  topts.verify_peer = false;
  PhotonHttpTransport transport(topts);

  OAuthTokenResult tok;
  ASSERT_EQ(run_device_code_flow(&transport, params, 10, nullptr, &tok, &err,
                                 10),
            0)
      << err;
  EXPECT_EQ(tok.access_token, "at-xyz");
  EXPECT_EQ(tok.refresh_token, "rt-xyz");
  EXPECT_NE(srv.last_token_body.find("grant_type=device_token"),
            std::string::npos);
  EXPECT_NE(srv.last_token_body.find("client_secret=bd-sk"), std::string::npos);

  opts.tls_verify = false;
  CloudDriveConfig cfg = build_ossfs_config_from_token(params, opts, tok);
  std::string cfg_path = tmp.path() + "/baidu.json";
  ASSERT_EQ(write_secret_file_atomic(cfg_path, cfg.to_json(), &err), 0) << err;
  CloudDriveConfig reloaded;
  ASSERT_EQ(load_cloud_drive_config(cfg_path, &reloaded, &err), 0) << err;
  EXPECT_EQ(reloaded.provider, Provider::kBaidu);
  EXPECT_EQ(reloaded.client_id, "bd-ak");
  EXPECT_EQ(reloaded.client_secret, "bd-sk");
  EXPECT_EQ(reloaded.refresh_token, "rt-xyz");
}

TEST(CloudDriveTransportTest, ResolverHonorsIpFamilyOptions) {
  INIT_PHOTON();
  MockOAuthServer srv;
  uint16_t port = srv.start();
  ASSERT_NE(port, 0);

  // Default (both IPv4 & IPv6 enabled): prefers IPv4 first on dual-stack hosts
  // (e.g. localhost) and connects to IPv4-only servers without stalling.
  {
    PhotonTransportOptions topts;
    topts.verify_peer = false;
    topts.timeout_us = 5ULL * 1000 * 1000;
    PhotonHttpTransport transport(topts);
    HttpRequest req;
    req.url = "http://localhost:" + std::to_string(port) + "/me/drive";
    HttpResponse resp;
    ASSERT_EQ(transport.send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
  }

  // IPv4-only (--enable_ipv6=false): connects to 127.0.0.1 and rejects [::1].
  {
    PhotonTransportOptions topts;
    topts.verify_peer = false;
    topts.enable_ipv4 = true;
    topts.enable_ipv6 = false;
    topts.timeout_us = 5ULL * 1000 * 1000;
    PhotonHttpTransport transport(topts);

    HttpRequest req_v4;
    req_v4.url = "http://127.0.0.1:" + std::to_string(port) + "/me/drive";
    HttpResponse resp_v4;
    ASSERT_EQ(transport.send(req_v4, resp_v4), 0);
    EXPECT_EQ(resp_v4.status, 200);

    // With enable_ipv6=false, an IPv6-only hostname must fail resolution even
    // when an IPv6 loopback server exists (never dials IPv6).
    HttpRequest req_v6;
    req_v6.url = "http://ip6-localhost:" + std::to_string(port) + "/me/drive";
    HttpResponse resp_v6;
    EXPECT_LT(transport.send(req_v6, resp_v6), 0);
  }

  // IPv6-only: rejects 127.0.0.1 without dialing IPv4.
  {
    PhotonTransportOptions topts;
    topts.verify_peer = false;
    topts.enable_ipv4 = false;
    topts.enable_ipv6 = true;
    topts.timeout_us = 5ULL * 1000 * 1000;
    PhotonHttpTransport transport(topts);

    HttpRequest req_v4;
    req_v4.url = "http://127.0.0.1:" + std::to_string(port) + "/me/drive";
    HttpResponse resp_v4;
    EXPECT_LT(transport.send(req_v4, resp_v4), 0);
  }
}

// ==================== Phase 3: Journal & Crash Recovery Tests ====================


TEST(CloudDriveJournalTest, CreateCheckpointReloadAndComplete) {
  TempDirGuard tmp("cd_journal_unit");
  std::string jdir = tmp.path() + "/journal";

  // Config round-trip for journal_dir and recover_on_mount.
  {
    const char *cfg_json = R"({
      "provider": "gdrive",
      "client_id": "cid",
      "client_secret": "csec",
      "refresh_token": "rt",
      "journal_dir": "/var/lib/ossfs2/j1",
      "recover_on_mount": false
    })";
    CloudDriveConfig cfg;
    std::string err;
    ASSERT_EQ(parse_cloud_drive_config(cfg_json, &cfg, &err), 0) << err;
    EXPECT_EQ(cfg.journal_dir, "/var/lib/ossfs2/j1");
    EXPECT_FALSE(cfg.recover_on_mount);

    CloudDriveConfig reloaded;
    ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &reloaded, &err), 0)
        << err;
    EXPECT_EQ(reloaded.journal_dir, "/var/lib/ossfs2/j1");
    EXPECT_FALSE(reloaded.recover_on_mount);
  }

  // derive_journal_dir isolation and explicit override.
  {
    CloudDriveConfig a, b;
    a.provider = Provider::kGoogleDrive;
    a.client_id = "cid-a";
    b.provider = Provider::kGoogleDrive;
    b.client_id = "cid-b";
    EXPECT_TRUE(derive_journal_dir(a, "").empty());
    std::string da = derive_journal_dir(a, "/tmp/stage");
    std::string db = derive_journal_dir(b, "/tmp/stage");
    EXPECT_NE(da, db);
    EXPECT_NE(da.find("/tmp/stage/.cd_journal/"), std::string::npos);
    a.journal_dir = "/custom/jdir";
    EXPECT_EQ(derive_journal_dir(a, "/tmp/stage"), "/custom/jdir");
  }

  UploadJournal j1(jdir, Provider::kGoogleDrive);
  ASSERT_EQ(j1.init(), 0);
  struct stat dir_st {};
  ASSERT_EQ(::stat(jdir.c_str(), &dir_st), 0);
  EXPECT_EQ(dir_st.st_mode & 0777, 0700u);

  std::string payload = "dirty-payload-bytes-0123456789";
  struct iovec iov {
    payload.data(), payload.size()
  };
  IovecUploadSource src(&iov, 1);

  UploadJournalEntry e1;
  bool reused = true;
  ASSERT_EQ(j1.begin_upload("/docs/report.bin", "id-target", "id-parent",
                            "report.bin", "ver-1", &src, &e1, &reused),
            0);
  EXPECT_FALSE(reused);
  EXPECT_EQ(e1.state, JournalState::kUploading);
  EXPECT_EQ(e1.file_size, payload.size());
  EXPECT_FALSE(e1.content_sha256.empty());

  struct stat fst {};
  ASSERT_EQ(::stat(j1.meta_path(e1.entry_id).c_str(), &fst), 0);
  EXPECT_EQ(fst.st_mode & 0777, 0600u);
  ASSERT_EQ(::stat(j1.data_path(e1.entry_id).c_str(), &fst), 0);
  EXPECT_EQ(fst.st_mode & 0777, 0600u);
  EXPECT_EQ(read_local_file(j1.data_path(e1.entry_id)), payload);

  UploadCheckpoint cp;
  cp.session_url = "https://upload.example/s1";
  cp.committed_offset = 10;
  cp.uploaded_parts = {0, 1};
  ASSERT_EQ(j1.update_checkpoint(e1.entry_id, cp), 0);

  // Drop stale .tmp and orphaned .data files to verify init() garbage-collects.
  {
    std::ofstream(jdir + "/stale.json.tmp.999.1") << "partial";
    std::ofstream(jdir + "/orphan_id.data") << "orphan";
  }

  // Simulate process crash mid-upload by opening a fresh UploadJournal on jdir.
  UploadJournal j2(jdir, Provider::kGoogleDrive);
  ASSERT_EQ(j2.init(), 0);
  EXPECT_FALSE(std::filesystem::exists(jdir + "/stale.json.tmp.999.1"));
  EXPECT_FALSE(std::filesystem::exists(jdir + "/orphan_id.data"));

  auto entries = j2.list_entries();
  ASSERT_EQ(entries.size(), 1u);
  EXPECT_EQ(entries[0].entry_id, e1.entry_id);
  EXPECT_EQ(entries[0].state, JournalState::kRetryPending);
  EXPECT_EQ(entries[0].next_retry_at, 0);
  EXPECT_EQ(entries[0].session_url, "https://upload.example/s1");
  EXPECT_EQ(entries[0].committed_offset, 10u);
  EXPECT_EQ(entries[0].uploaded_parts, (std::vector<uint64_t>{0, 1}));
  EXPECT_EQ(entries[0].target_id, "id-target");
  EXPECT_EQ(entries[0].expected_version, "ver-1");

  // Matching content reuses the existing entry and saved session checkpoint.
  UploadJournalEntry e_reused;
  ASSERT_EQ(j2.begin_upload("/docs/report.bin", "id-target", "id-parent",
                            "report.bin", "ver-1", &src, &e_reused, &reused),
            0);
  EXPECT_TRUE(reused);
  EXPECT_EQ(e_reused.entry_id, e1.entry_id);
  EXPECT_EQ(e_reused.session_url, "https://upload.example/s1");
  EXPECT_EQ(e_reused.committed_offset, 10u);

  // mark_retry_pending applies backoff within the same process...
  time_t now = time(nullptr);
  j2.mark_retry_pending(e_reused.entry_id, -EIO, 60);
  EXPECT_FALSE(j2.has_due_pending(now));
  EXPECT_TRUE(j2.has_due_pending(now + 61));

  // ...while a process restart resets next_retry_at so mount recovery runs now.
  UploadJournal j3(jdir, Provider::kGoogleDrive);
  ASSERT_EQ(j3.init(), 0);
  EXPECT_TRUE(j3.has_due_pending(now));

  // Different content for the same path supersedes the old entry and cleans up
  // its files.
  std::string payload2 = "updated-payload-contents";
  struct iovec iov2 {
    payload2.data(), payload2.size()
  };
  IovecUploadSource src2(&iov2, 1);
  UploadJournalEntry e2;
  ASSERT_EQ(j3.begin_upload("/docs/report.bin", "id-target", "id-parent",
                            "report.bin", "ver-1", &src2, &e2, &reused),
            0);
  EXPECT_FALSE(reused);
  EXPECT_NE(e2.entry_id, e1.entry_id);
  EXPECT_FALSE(std::filesystem::exists(j3.meta_path(e1.entry_id)));
  EXPECT_FALSE(std::filesystem::exists(j3.data_path(e1.entry_id)));
  EXPECT_TRUE(std::filesystem::exists(j3.data_path(e2.entry_id)));

  // complete() deletes both .json and .data.
  j3.complete(e2.entry_id);
  EXPECT_FALSE(std::filesystem::exists(j3.meta_path(e2.entry_id)));
  EXPECT_FALSE(std::filesystem::exists(j3.data_path(e2.entry_id)));
  EXPECT_TRUE(j3.list_entries().empty());
}

TEST(CloudDriveJournalTest, ConflictPreservationAndDeduplication) {
  TempDirGuard tmp("cd_journal_conflict");
  std::string jdir = tmp.path() + "/journal";

  UploadJournal j(jdir, Provider::kOneDrive);
  ASSERT_EQ(j.init(), 0);

  std::string local_bytes = "local-edited-bytes-must-not-be-lost";
  struct iovec iov {
    local_bytes.data(), local_bytes.size()
  };
  IovecUploadSource src(&iov, 1);

  UploadJournalEntry e1;
  ASSERT_EQ(j.begin_upload("/notes.txt", "od-1", "root", "notes.txt", "v1",
                           &src, &e1),
            0);
  j.mark_conflict(e1.entry_id, "v2-remote", -ESTALE);

  // Repeated conflict (e.g. fsync + close on same handle) is deduplicated.
  UploadJournalEntry e2;
  ASSERT_EQ(j.begin_upload("/notes.txt", "od-1", "root", "notes.txt", "v1",
                           &src, &e2),
            0);
  j.mark_conflict(e2.entry_id, "v2-remote", -ESTALE);

  auto entries = j.list_entries();
  ASSERT_EQ(entries.size(), 1u);
  EXPECT_EQ(entries[0].state, JournalState::kConflict);
  EXPECT_EQ(entries[0].expected_version, "v1");
  EXPECT_EQ(entries[0].remote_version, "v2-remote");
  EXPECT_EQ(read_local_file(j.data_path(entries[0].entry_id)), local_bytes);

  // Conflicts are never auto-retried or dropped by discard_pending_for_path.
  EXPECT_FALSE(j.has_due_pending());
  EXPECT_TRUE(j.claim_due_entries().empty());
  j.discard_pending_for_path("/notes.txt");
  EXPECT_EQ(j.list_entries().size(), 1u);
}

TEST(CloudDriveApiTest, GoogleDriveResumeFromCheckpointAndExpiry) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.upload_chunk_size = 1280 * 1024;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0);
  auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");

  const uint64_t chunk = cfg.upload_chunk_size;
  std::string payload(2 * chunk + 500, '\0');
  for (size_t i = 0; i < payload.size(); i++) {
    payload[i] = static_cast<char>('A' + (i % 26));
  }
  struct iovec iov {
    payload.data(), payload.size()
  };
  IovecUploadSource src(&iov, 1);

  // Case 1: Resume saved session at chunk 1 (no POST, chunk 0 not re-sent).
  {
    int post_calls = 0;
    std::vector<std::string> put_ranges;
    std::string assembled = payload.substr(0, chunk);
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) {
          if (req.method == HttpMethod::kPost) {
            post_calls++;
            resp.status = 500;
            return 0;
          }
          if (req.url == "https://upload.example/s-resume") {
            std::string cr = header_value(req.headers, "Content-Range");
            if (cr.rfind("bytes */", 0) == 0) {
              resp.status = 308;
              resp.headers.push_back(
                  {"Range", "bytes=0-" + std::to_string(assembled.size() - 1)});
              return 0;
            }
            put_ranges.push_back(cr);
            assembled.append(req.body);
            if (assembled.size() < payload.size()) {
              resp.status = 308;
              resp.headers.push_back(
                  {"Range", "bytes=0-" + std::to_string(assembled.size() - 1)});
            } else {
              resp.status = 200;
              resp.body =
                  R"({"id":"gd-resumed","name":"r.bin","mimeType":"application/octet-stream","size":")" +
                  std::to_string(payload.size()) +
                  R"(","modifiedTime":"2026-01-01T00:00:00Z","md5Checksum":"m1","parents":["root"]})";
            }
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, tokens, std::move(transport));
    UploadSessionState state;
    state.session_url = "https://upload.example/s-resume";
    state.committed_offset = chunk;
    std::vector<UploadCheckpoint> cps;
    state.on_checkpoint = [&](const UploadCheckpoint &cp) {
      cps.push_back(cp);
    };

    DriveItem out;
    ASSERT_EQ(api->upload_new("root", "r.bin", &src, &out, &state), 0);
    EXPECT_EQ(post_calls, 0);
    ASSERT_EQ(put_ranges.size(), 2u);
    EXPECT_EQ(put_ranges[0].rfind("bytes " + std::to_string(chunk) + "-", 0),
              0u);
    EXPECT_EQ(assembled, payload);
    EXPECT_EQ(out.id, "gd-resumed");
    EXPECT_FALSE(cps.empty());
  }

  // Case 2: Saved session already completed before crash (probe returns 200).
  {
    int post_calls = 0;
    int data_puts = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) {
          if (req.method == HttpMethod::kPost) post_calls++;
          if (req.url == "https://upload.example/s-done") {
            if (!req.body.empty()) data_puts++;
            resp.status = 200;
            resp.body =
                R"({"id":"gd-done","name":"r.bin","mimeType":"application/octet-stream","size":")" +
                std::to_string(payload.size()) +
                R"(","modifiedTime":"2026-01-01T00:00:00Z","md5Checksum":"m2","parents":["root"]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_google_drive_api(cfg, tokens, std::move(transport));
    UploadSessionState state;
    state.session_url = "https://upload.example/s-done";
    DriveItem out;
    ASSERT_EQ(api->upload_new("root", "r.bin", &src, &out, &state), 0);
    EXPECT_EQ(post_calls, 0);
    EXPECT_EQ(data_puts, 0);
    EXPECT_EQ(out.id, "gd-done");
  }

  // Case 3: Expired session (410) when file already materialized -> switches to
  // PATCH (upload_replace) instead of POST so no duplicate is created.
  {
    int post_calls = 0;
    int patch_calls = 0;
    std::string assembled;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) {
          if (req.url == "https://upload.example/s-expired") {
            resp.status = 410;
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/drive/v3/files?q=") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"files":[{"id":"gd-existing","name":"r.bin","mimeType":"application/octet-stream","size":"10","modifiedTime":"2026-01-01T00:00:00Z","md5Checksum":"old","parents":["root"]}]})";
            return 0;
          }
          if (req.method == HttpMethod::kPost) {
            post_calls++;
            resp.status = 500;
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/upload/drive/v3/files/gd-existing") !=
                  std::string::npos) {
            patch_calls++;
            resp.status = 200;
            resp.headers.push_back(
                {"Location", "https://upload.example/s-fresh"});
            return 0;
          }
          if (req.url == "https://upload.example/s-fresh") {
            assembled.append(req.body);
            if (assembled.size() < payload.size()) {
              resp.status = 308;
              resp.headers.push_back(
                  {"Range", "bytes=0-" + std::to_string(assembled.size() - 1)});
            } else {
              resp.status = 200;
              resp.body =
                  R"({"id":"gd-existing","name":"r.bin","mimeType":"application/octet-stream","size":")" +
                  std::to_string(payload.size()) +
                  R"(","modifiedTime":"2026-01-01T00:00:00Z","md5Checksum":"m3","parents":["root"]})";
            }
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_google_drive_api(cfg, tokens, std::move(transport));
    UploadSessionState state;
    state.session_url = "https://upload.example/s-expired";
    DriveItem out;
    ASSERT_EQ(api->upload_new("root", "r.bin", &src, &out, &state), 0);
    EXPECT_EQ(post_calls, 0);
    EXPECT_EQ(patch_calls, 1);
    EXPECT_EQ(out.id, "gd-existing");
    EXPECT_EQ(assembled, payload);
  }
}

TEST(CloudDriveApiTest, OneDriveResumeFromCheckpointAndExpiry) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.drive_id = "drv-1";
  cfg.upload_chunk_size = 1280 * 1024;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0);
  auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");

  const uint64_t chunk = cfg.upload_chunk_size;
  // > 4 MiB so OneDrive uses createUploadSession.
  std::string payload(4 * 1024 * 1024 + 321, '\0');
  for (size_t i = 0; i < payload.size(); i++) {
    payload[i] = static_cast<char>('0' + (i % 10));
  }
  struct iovec iov {
    payload.data(), payload.size()
  };
  IovecUploadSource src(&iov, 1);

  int create_calls = 0;
  int delete_calls = 0;
  bool fail_after_first = true;
  bool expire_session = false;
  std::string assembled;
  std::vector<std::string> put_ranges;

  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) {
        if (req.url.find("/createUploadSession") != std::string::npos) {
          create_calls++;
          assembled.clear();
          resp.status = 200;
          resp.body = "{\"uploadUrl\":\"https://od-up.example/sess-" +
                      std::to_string(create_calls) + "\"}";
          return 0;
        }
        if (req.url.rfind("https://od-up.example/sess-", 0) == 0) {
          if (req.method == HttpMethod::kDelete) {
            delete_calls++;
            resp.status = 204;
            return 0;
          }
          if (expire_session && req.url == "https://od-up.example/sess-1") {
            resp.status = 404;
            return 0;
          }
          if (req.method == HttpMethod::kGet) {
            resp.status = 200;
            resp.body = "{\"nextExpectedRanges\":[\"" +
                        std::to_string(assembled.size()) + "-\"]}";
            return 0;
          }
          if (req.method == HttpMethod::kPut) {
            std::string cr = header_value(req.headers, "Content-Range");
            if (fail_after_first && !assembled.empty()) {
              resp.status = 500;
              return 0;
            }
            put_ranges.push_back(cr);
            assembled.append(req.body);
            if (assembled.size() < payload.size()) {
              resp.status = 202;
              resp.body = "{\"nextExpectedRanges\":[\"" +
                          std::to_string(assembled.size()) + "-\"]}";
            } else {
              resp.status = 200;
              resp.body =
                  R"({"id":"od-big","name":"big.bin","size":)" +
                  std::to_string(payload.size()) +
                  R"(,"file":{},"lastModifiedDateTime":"2026-01-01T00:00:00Z","cTag":"ct1","parentReference":{"id":"root"}})";
            }
            return 0;
          }
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_onedrive_api(cfg, tokens, std::move(transport));
  static_cast<CloudApiBase *>(api.get())->set_retry_policy({3, 1, 10});

  // Attempt 1: chunk 0 commits, chunk 1 fails -> session is NOT cancelled when
  // state != nullptr, and state holds uploadUrl + committed_offset == chunk.
  UploadSessionState state;
  DriveItem out;
  EXPECT_LT(api->upload_new("root", "big.bin", &src, &out, &state), 0);
  EXPECT_EQ(create_calls, 1);
  EXPECT_EQ(delete_calls, 0);
  EXPECT_EQ(state.session_url, "https://od-up.example/sess-1");
  EXPECT_EQ(state.committed_offset, chunk);

  // Attempt 2: resume from state -> no new createUploadSession, starts at chunk.
  fail_after_first = false;
  put_ranges.clear();
  ASSERT_EQ(api->upload_new("root", "big.bin", &src, &out, &state), 0);
  EXPECT_EQ(create_calls, 1);
  EXPECT_FALSE(put_ranges.empty());
  EXPECT_EQ(put_ranges[0].rfind("bytes " + std::to_string(chunk) + "-", 0), 0u);
  EXPECT_EQ(assembled, payload);
  EXPECT_EQ(out.id, "od-big");

  // Attempt 3: expired session (404 on GET uploadUrl) -> falls back to fresh
  // createUploadSession cleanly.
  expire_session = true;
  UploadSessionState expired_state;
  expired_state.session_url = "https://od-up.example/sess-1";
  expired_state.committed_offset = chunk;
  ASSERT_EQ(api->upload_new("root", "big.bin", &src, &out, &expired_state), 0);
  EXPECT_EQ(create_calls, 2);
  EXPECT_EQ(assembled, payload);
}

TEST(CloudDriveApiTest, BaiduResumeFromCheckpointAndExpiry) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kBaidu;
  cfg.client_id = "bd-cid";
  cfg.client_secret = "bd-csec";
  cfg.refresh_token = "bd-rt";
  cfg.access_token = "bd-at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.api_base_url = "http://mock.bd";
  cfg.upload_base_url = "http://mock-up.bd";
  cfg.upload_chunk_size = 1024;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;
  auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");

  std::string payload(2500, '\0');
  for (size_t i = 0; i < payload.size(); i++) {
    payload[i] = static_cast<char>('a' + (i % 26));
  }
  struct iovec iov {
    payload.data(), payload.size()
  };
  IovecUploadSource src(&iov, 1);

  int precreate_calls = 0;
  bool reject_saved_uploadid = false;
  std::vector<int> uploaded_partseqs;
  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) {
        if (req.url.find("method=precreate") != std::string::npos) {
          precreate_calls++;
          resp.status = 200;
          resp.body =
              R"({"errno":0,"return_type":1,"uploadid":"up-fresh","block_list":[0,1,2]})";
          return 0;
        }
        if (req.url.find("/rest/2.0/pcs/superfile2") != std::string::npos) {
          if (reject_saved_uploadid &&
              req.url.find("uploadid=up-expired") != std::string::npos) {
            resp.status = 404;
            resp.body = R"({"error_code":31066})";
            return 0;
          }
          size_t ps = req.url.find("partseq=");
          if (ps != std::string::npos) {
            uploaded_partseqs.push_back(std::stoi(req.url.substr(ps + 8)));
          }
          resp.status = 200;
          resp.body = R"({"errno":0})";
          return 0;
        }
        if (req.url.find("method=create") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"errno":0,"fs_id":9001,"path":"/resumed.bin","size":2500,"mtime":1700000000,"isdir":0,"md5":"abc"})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_baidu_drive_api(cfg, tokens, std::move(transport));
  static_cast<CloudApiBase *>(api.get())->set_retry_policy({3, 1, 10});

  // Case 1: Resume with saved uploadid and part 0 already uploaded -> skips
  // precreate and part 0, uploads only parts 1 & 2, then commits.
  UploadSessionState state;
  state.session_url = "up-saved";
  state.uploaded_parts = {0};
  state.committed_offset = 1024;
  DriveItem out;
  ASSERT_EQ(api->upload_new("/", "resumed.bin", &src, &out, &state), 0);
  EXPECT_EQ(precreate_calls, 0);
  EXPECT_EQ(uploaded_partseqs, (std::vector<int>{1, 2}));
  EXPECT_EQ(out.fs_id, 9001u);

  // Case 2: Expired uploadid -> falls back to fresh precreate + all 3 slices.
  reject_saved_uploadid = true;
  uploaded_partseqs.clear();
  UploadSessionState expired;
  expired.session_url = "up-expired";
  expired.uploaded_parts = {0};
  expired.committed_offset = 1024;
  ASSERT_EQ(api->upload_new("/", "resumed.bin", &src, &out, &expired), 0);
  EXPECT_EQ(precreate_calls, 1);
  EXPECT_EQ(uploaded_partseqs, (std::vector<int>{0, 1, 2}));
}

TEST(CloudDriveMockServerTest, RestartRecoveryGoogleDrive) {
  INIT_PHOTON();
  TempDirGuard staging("cd_gd_recover_stage");
  TempDirGuard jguard("cd_gd_recover_journal");
  const uint64_t chunk = 1280 * 1024;

  MockCloudHttpServer server(Provider::kGoogleDrive);
  std::string orig_conflict(16384, 'A');
  server.add_node({"id-cr", "conflict_restart.bin", "root-id", false, false,
                   orig_conflict, "v1"});
  uint16_t port = server.start();
  ASSERT_NE(port, 0);

  // 1. Multi-chunk new file fails on chunk 2 -> crash -> Mount #2 auto-resumes
  //    from chunk 2 without creating duplicates or re-uploading chunk 0.
  std::string big(2 * chunk + 777, '\0');
  for (size_t i = 0; i < big.size(); i++) {
    big[i] = static_cast<char>('A' + (i % 23));
  }
  {
    auto m1 = mount_cloud_fs(Provider::kGoogleDrive, port, staging.path(),
                             chunk, jguard.path(), true, true);
    uint64_t nid = 0;
    struct stat st {};
    void *fh = nullptr;
    ASSERT_EQ(m1->fs->creat(kMountPointNodeId, "crash_resume.bin",
                            O_RDWR | O_CREAT, 0644, 0, 0, 0, &nid, &st, &fh),
              0);
    ASSERT_EQ(m1->fs->write(nid, fh, big.data(), big.size(), 0),
              static_cast<ssize_t>(big.size()));

    server.set_fail_chunk_puts_after(1, 100);
    EXPECT_LT(m1->fs->fsync(nid, fh, false), 0);
    EXPECT_LT(m1->fs->release(nid, fh), 0);
    EXPECT_EQ(server.count_nodes_named("root-id", "crash_resume.bin"), 0);

    auto jentries = m1->store->journal()->list_entries();
    ASSERT_EQ(jentries.size(), 1u);
    EXPECT_EQ(jentries[0].state, JournalState::kRetryPending);
    EXPECT_FALSE(jentries[0].session_url.empty());
    EXPECT_EQ(jentries[0].committed_offset, chunk);
  }

  server.set_fail_chunk_puts_after(0, 0);
  server.clear_upload_stats();

  {
    auto m2 = mount_cloud_fs(Provider::kGoogleDrive, port, staging.path(),
                             chunk, jguard.path(), true, true);
    EXPECT_EQ(server.session_creates(), 0);
    auto offsets = server.chunk_put_offsets();
    ASSERT_FALSE(offsets.empty());
    EXPECT_EQ(offsets[0], chunk);
    EXPECT_EQ(server.count_nodes_named("root-id", "crash_resume.bin"), 1);
    EXPECT_EQ(server.get_single_node_data_named("root-id", "crash_resume.bin"),
              big);
    EXPECT_TRUE(m2->store->journal()->list_entries().empty());

    uint64_t nid = 0;
    struct stat st {};
    ASSERT_EQ(m2->fs->lookup(kMountPointNodeId, "crash_resume.bin", &nid, &st),
              0);
    EXPECT_EQ(read_fs_file(m2->fs.get(), nid, st.st_size), big);
  }

  // 2. Conflict across restart: Mount #1 fails uploading overwrite -> crash ->
  //    another client updates remote -> Mount #2 preserves local data as
  //    kConflict and never silently overwrites remote.
  std::string local_edit(4096, 'L');
  std::string expected_local = orig_conflict;
  expected_local.replace(0, local_edit.size(), local_edit);
  {
    auto m1 = mount_cloud_fs(Provider::kGoogleDrive, port, staging.path(),
                             chunk, jguard.path(), true, true);
    uint64_t nid = 0;
    struct stat st {};
    ASSERT_EQ(
        m1->fs->lookup(kMountPointNodeId, "conflict_restart.bin", &nid, &st),
        0);
    void *fh = nullptr;
    bool keep = false;
    ASSERT_EQ(m1->fs->open(nid, O_RDWR, &fh, &keep), 0);
    ASSERT_EQ(m1->fs->write(nid, fh, local_edit.data(), local_edit.size(), 0),
              static_cast<ssize_t>(local_edit.size()));
    server.set_fail_uploads(100);
    EXPECT_LT(m1->fs->fsync(nid, fh, false), 0);
    EXPECT_LT(m1->fs->release(nid, fh), 0);
  }

  server.set_fail_uploads(0);
  std::string remote_winner(16384, 'R');
  server.update_node_content("id-cr", remote_winner, "v2-remote");

  {
    auto m2 = mount_cloud_fs(Provider::kGoogleDrive, port, staging.path(),
                             chunk, jguard.path(), true, true);
    EXPECT_EQ(server.get_node_data("id-cr"), remote_winner);
    auto jentries = m2->store->journal()->list_entries();
    ASSERT_EQ(jentries.size(), 1u);
    EXPECT_EQ(jentries[0].state, JournalState::kConflict);
    EXPECT_EQ(jentries[0].expected_version, "v1");
    EXPECT_EQ(jentries[0].remote_version, "v2-remote");
    EXPECT_EQ(
        read_local_file(m2->store->journal()->data_path(jentries[0].entry_id)),
        expected_local);
  }

  // 3. recover_on_mount = false skips automatic startup recovery until invoked.
  TempDirGuard jguard2("cd_gd_norecover_journal");
  {
    auto m1 = mount_cloud_fs(Provider::kGoogleDrive, port, staging.path(),
                             chunk, jguard2.path(), false, true);
    uint64_t nid = 0;
    struct stat st {};
    void *fh = nullptr;
    ASSERT_EQ(m1->fs->creat(kMountPointNodeId, "deferred.txt",
                            O_WRONLY | O_CREAT, 0644, 0, 0, 0, &nid, &st, &fh),
              0);
    ASSERT_EQ(m1->fs->write(nid, fh, "wait-for-manual", 15, 0), 15);
    server.set_fail_uploads(100);
    EXPECT_LT(m1->fs->fsync(nid, fh, false), 0);
    EXPECT_LT(m1->fs->release(nid, fh), 0);
  }
  server.set_fail_uploads(0);
  {
    auto m2 = mount_cloud_fs(Provider::kGoogleDrive, port, staging.path(),
                             chunk, jguard2.path(), false, true);
    EXPECT_EQ(server.count_nodes_named("root-id", "deferred.txt"), 0);
    EXPECT_EQ(m2->store->journal()->list_entries().size(), 1u);

    RecoveryReport rep;
    ASSERT_EQ(m2->executor->perform(
                  [&]() { return m2->store->recover_pending_uploads(&rep); }),
              0);
    EXPECT_EQ(rep.recovered, 1u);
    EXPECT_EQ(server.count_nodes_named("root-id", "deferred.txt"), 1);
    EXPECT_EQ(server.get_single_node_data_named("root-id", "deferred.txt"),
              "wait-for-manual");
    EXPECT_TRUE(m2->store->journal()->list_entries().empty());
  }
}

TEST(CloudDriveMockServerTest, RestartRecoveryOneDrive) {
  INIT_PHOTON();
  TempDirGuard staging("cd_od_recover_stage");
  TempDirGuard jguard("cd_od_recover_journal");
  const uint64_t chunk = 1280 * 1024;

  MockCloudHttpServer server(Provider::kOneDrive);
  std::string orig_conflict(16384, 'M');
  server.add_node({"od-cr", "od_conflict.bin", "root-id", false, false,
                   orig_conflict, "v1"});
  uint16_t port = server.start();
  ASSERT_NE(port, 0);

  // 1. Multi-chunk (> 4 MiB) upload fails after 2 chunks -> crash -> Mount #2
  //    auto-resumes from offset 2 * chunk without recreating or cancelling.
  std::string big(4 * 1024 * 1024 + 512, '\0');
  for (size_t i = 0; i < big.size(); i++) {
    big[i] = static_cast<char>('0' + (i % 10));
  }
  {
    auto m1 = mount_cloud_fs(Provider::kOneDrive, port, staging.path(), chunk,
                             jguard.path(), true, true);
    uint64_t nid = 0;
    struct stat st {};
    void *fh = nullptr;
    ASSERT_EQ(m1->fs->creat(kMountPointNodeId, "od_resume.bin",
                            O_RDWR | O_CREAT, 0644, 0, 0, 0, &nid, &st, &fh),
              0);
    size_t off = 0;
    while (off < big.size()) {
      size_t n = std::min<size_t>(1024 * 1024, big.size() - off);
      ASSERT_EQ(m1->fs->write(nid, fh, big.data() + off, n, off),
                static_cast<ssize_t>(n));
      off += n;
    }

    server.set_fail_chunk_puts_after(2, 100);
    EXPECT_LT(m1->fs->fsync(nid, fh, false), 0);
    EXPECT_LT(m1->fs->release(nid, fh), 0);
    EXPECT_EQ(server.session_cancels(), 0);
    EXPECT_EQ(server.count_nodes_named("root-id", "od_resume.bin"), 0);

    auto jentries = m1->store->journal()->list_entries();
    ASSERT_EQ(jentries.size(), 1u);
    EXPECT_EQ(jentries[0].state, JournalState::kRetryPending);
    EXPECT_FALSE(jentries[0].session_url.empty());
    EXPECT_EQ(jentries[0].committed_offset, 2 * chunk);
  }

  server.set_fail_chunk_puts_after(0, 0);
  server.clear_upload_stats();

  {
    auto m2 = mount_cloud_fs(Provider::kOneDrive, port, staging.path(), chunk,
                             jguard.path(), true, true);
    EXPECT_EQ(server.session_creates(), 0);
    auto offsets = server.chunk_put_offsets();
    ASSERT_FALSE(offsets.empty());
    EXPECT_EQ(offsets[0], 2 * chunk);
    EXPECT_EQ(server.count_nodes_named("root-id", "od_resume.bin"), 1);
    EXPECT_EQ(server.get_single_node_data_named("root-id", "od_resume.bin"),
              big);
    EXPECT_TRUE(m2->store->journal()->list_entries().empty());
  }

  // 2. Conflict across restart on OneDrive.
  std::string local_edit(4096, 'Z');
  std::string expected_local = orig_conflict;
  expected_local.replace(0, local_edit.size(), local_edit);
  {
    auto m1 = mount_cloud_fs(Provider::kOneDrive, port, staging.path(), chunk,
                             jguard.path(), true, true);
    uint64_t nid = 0;
    struct stat st {};
    ASSERT_EQ(m1->fs->lookup(kMountPointNodeId, "od_conflict.bin", &nid, &st),
              0);
    void *fh = nullptr;
    bool keep = false;
    ASSERT_EQ(m1->fs->open(nid, O_RDWR, &fh, &keep), 0);
    ASSERT_EQ(m1->fs->write(nid, fh, local_edit.data(), local_edit.size(), 0),
              static_cast<ssize_t>(local_edit.size()));
    server.set_fail_uploads(100);
    EXPECT_LT(m1->fs->fsync(nid, fh, false), 0);
    EXPECT_LT(m1->fs->release(nid, fh), 0);
  }
  server.set_fail_uploads(0);
  std::string remote_winner(16384, 'K');
  server.update_node_content("od-cr", remote_winner, "v2-od-remote");

  {
    auto m2 = mount_cloud_fs(Provider::kOneDrive, port, staging.path(), chunk,
                             jguard.path(), true, true);
    EXPECT_EQ(server.get_node_data("od-cr"), remote_winner);
    auto jentries = m2->store->journal()->list_entries();
    ASSERT_EQ(jentries.size(), 1u);
    EXPECT_EQ(jentries[0].state, JournalState::kConflict);
    EXPECT_EQ(jentries[0].expected_version, "v1");
    EXPECT_EQ(jentries[0].remote_version, "v2-od-remote");
    EXPECT_EQ(
        read_local_file(m2->store->journal()->data_path(jentries[0].entry_id)),
        expected_local);
  }
}

TEST(CloudDriveMockServerTest, RestartRecoveryBaidu) {
  INIT_PHOTON();
  TempDirGuard staging("cd_bd_recover_stage");
  TempDirGuard jguard("cd_bd_recover_journal");
  const uint64_t chunk = 1024 * 1024;

  MockCloudHttpServer server(Provider::kBaidu);
  uint16_t port = server.start();
  ASSERT_NE(port, 0);

  // 3-slice file fails on slice 1 -> crash -> Mount #2 resumes via persisted
  // uploadid, skipping precreate and slice 0.
  std::string big(2 * chunk + 333, '\0');
  for (size_t i = 0; i < big.size(); i++) {
    big[i] = static_cast<char>('a' + (i % 26));
  }
  std::vector<uint64_t> first_done_parts;
  {
    auto m1 = mount_cloud_fs(Provider::kBaidu, port, staging.path(), chunk,
                             jguard.path(), true, true);
    uint64_t nid = 0;
    struct stat st {};
    void *fh = nullptr;
    ASSERT_EQ(m1->fs->creat(kMountPointNodeId, "bd_resume.bin",
                            O_RDWR | O_CREAT, 0644, 0, 0, 0, &nid, &st, &fh),
              0);
    ASSERT_EQ(m1->fs->write(nid, fh, big.data(), big.size(), 0),
              static_cast<ssize_t>(big.size()));

    server.set_fail_chunk_puts_after(1, 100);
    EXPECT_LT(m1->fs->fsync(nid, fh, false), 0);
    EXPECT_LT(m1->fs->release(nid, fh), 0);
    EXPECT_EQ(server.count_nodes_named("/", "bd_resume.bin"), 0);

    auto jentries = m1->store->journal()->list_entries();
    ASSERT_EQ(jentries.size(), 1u);
    EXPECT_EQ(jentries[0].state, JournalState::kRetryPending);
    EXPECT_FALSE(jentries[0].session_url.empty());
    ASSERT_EQ(jentries[0].uploaded_parts.size(), 1u);
    EXPECT_LT(jentries[0].uploaded_parts[0], 3u);
    first_done_parts = jentries[0].uploaded_parts;
  }

  server.set_fail_chunk_puts_after(0, 0);
  server.clear_upload_stats();

  {
    auto m2 = mount_cloud_fs(Provider::kBaidu, port, staging.path(), chunk,
                             jguard.path(), true, true);
    EXPECT_EQ(server.session_creates(), 0);
    auto resumed = server.chunk_put_offsets();
    ASSERT_EQ(resumed.size(), 2u);
    std::vector<uint64_t> combined = first_done_parts;
    combined.insert(combined.end(), resumed.begin(), resumed.end());
    std::sort(combined.begin(), combined.end());
    EXPECT_EQ(combined, (std::vector<uint64_t>{0, 1, 2}));
    EXPECT_EQ(server.count_nodes_named("/", "bd_resume.bin"), 1);
    EXPECT_EQ(server.get_node_data("/bd_resume.bin"), big);
    EXPECT_TRUE(m2->store->journal()->list_entries().empty());

    uint64_t nid = 0;
    struct stat st {};
    ASSERT_EQ(m2->fs->lookup(kMountPointNodeId, "bd_resume.bin", &nid, &st), 0);
    EXPECT_EQ(read_fs_file(m2->fs.get(), nid, st.st_size), big);
  }
}

TEST(CloudDriveIdCacheTest, NegativeCacheAndMissingLeafNoRootRewalk) {
  // 1. Unit-level negative cache lifecycle: put_negative -> kNegative ->
  //    overwritten by put() -> cleared by sync_dir_children / erase_subtree.
  IdPathCache cache(60ULL * 1000 * 1000, 10ULL * 1000 * 1000);
  DriveItem got;
  EXPECT_EQ(cache.lookup("/dir/missing", &got),
            IdPathCache::LookupStatus::kMiss);
  cache.put_negative("/dir/missing");
  EXPECT_EQ(cache.lookup("/dir/missing", &got),
            IdPathCache::LookupStatus::kNegative);
  EXPECT_FALSE(cache.get("/dir/missing", &got));

  cache.put("/dir/missing", {"id1", "missing", "dir-id", false, 5, {}, "v1"});
  EXPECT_EQ(cache.lookup("/dir/missing", &got),
            IdPathCache::LookupStatus::kHit);
  EXPECT_EQ(got.id, "id1");

  cache.put_negative("/dir/gone");
  cache.move_subtree("/dir", "/dir2");
  // Negative entries are never copied to destination on subtree rename.
  EXPECT_EQ(cache.lookup("/dir2/gone", &got), IdPathCache::LookupStatus::kMiss);
  EXPECT_EQ(cache.lookup("/dir2/missing", &got),
            IdPathCache::LookupStatus::kHit);

  // 2. Store-level: missing leaf in cached subdir must NOT wipe parent or
  //    rewalk from root, and consecutive lookup + create + upload must only
  //    issue 1 remote find_children + 1 upload (not 12+ metadata RTTs).
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.drive_id = "drv-1";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);
  shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});
  shared->id_cache->put("/sub", {"sub-id", "sub", "root-id", true, 0, {}, ""});
  shared->id_cache->put(
      "/sub/sibling.txt",
      {"sib-id", "sibling.txt", "sub-id", false, 4, {}, "v-sib"});

  int root_calls = 0;
  int find_sub_calls = 0;
  int find_new_calls = 0;
  int upload_calls = 0;
  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) {
        if (req.url.find("/root?") != std::string::npos) {
          root_calls++;
          resp.status = 200;
          resp.body = R"({"id":"root-id","name":"root","folder":{}})";
          return 0;
        }
        if (req.url.find("/items/root-id:/sub:") != std::string::npos) {
          find_sub_calls++;
          resp.status = 200;
          resp.body =
              R"({"id":"sub-id","name":"sub","folder":{},"parentReference":{"id":"root-id"}})";
          return 0;
        }
        if (req.method == HttpMethod::kGet &&
            req.url.find("/items/sub-id:/new.bin:") != std::string::npos) {
          find_new_calls++;
          resp.status = 404;
          resp.body = R"({"error":{"code":"itemNotFound"}})";
          return 0;
        }
        if (req.method == HttpMethod::kPut &&
            req.url.find("/items/sub-id:/new.bin:/content") !=
                std::string::npos) {
          upload_calls++;
          resp.status = 201;
          resp.body =
              R"({"id":"new-id","name":"new.bin","size":4,"file":{},"cTag":"v1","parentReference":{"id":"sub-id"}})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                              shared->download_urls);
  ObjStoreOptions opts;
  CloudDriveStore store(shared, std::move(api), opts);

  struct stat st {};
  std::string etag;
  // First stat misses remotely once and records negative cache without
  // invalidating /sub or /sub/sibling.txt.
  EXPECT_EQ(store.stat("/sub/new.bin", &st, &etag), -ENOENT);
  EXPECT_EQ(root_calls, 0);
  EXPECT_EQ(find_sub_calls, 0);
  EXPECT_EQ(find_new_calls, 1);
  EXPECT_TRUE(shared->id_cache->get("/sub/sibling.txt", &got));

  // Second stat (create_internal check) hits negative cache: 0 remote calls.
  EXPECT_EQ(store.stat("/sub/new.bin", &st, &etag), -ENOENT);
  EXPECT_EQ(find_new_calls, 1);

  // Upload (fsync) hits negative cache for /sub/new.bin and positive cache
  // for /sub, going straight to PUT: 0 additional lookup calls!
  std::string data = "test";
  struct iovec iov {
    data.data(), data.size()
  };
  ASSERT_EQ(store.put_object("/sub/new.bin", &iov, 1, nullptr, 0644, &etag), 4);
  EXPECT_EQ(root_calls, 0);
  EXPECT_EQ(find_sub_calls, 0);
  EXPECT_EQ(find_new_calls, 1);
  EXPECT_EQ(upload_calls, 1);
  EXPECT_EQ(store.stat("/sub/new.bin", &st, &etag), 0);
  EXPECT_EQ(st.st_size, 4);
}

TEST(CloudDriveApiTest, OneDrivePrePopulatedDownloadUrlAndCrossInstanceCache) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.drive_id = "drv-1";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;
  auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
  auto dl_cache = std::make_shared<DownloadUrlCache>();

  int content_302_calls = 0;
  int cdn1_calls = 0;
  int cdn2_calls = 0;
  bool expire_cdn1 = false;
  bool saw_cdn_auth = false;

  auto make_handler = [&]() {
    return [&](const FakeHttpTransport::RecordedRequest &req,
               HttpResponse &resp) {
      if (req.url.find("/items/root-id:/file.bin:") != std::string::npos) {
        EXPECT_NE(req.url.find("content.downloadUrl"), std::string::npos);
        resp.status = 200;
        resp.body =
            R"({"id":"od-f1","name":"file.bin","size":10,"file":{},"cTag":"v1","parentReference":{"id":"root-id"},"@microsoft.graph.downloadUrl":"https://cdn.example/prepop?sig=1"})";
        return 0;
      }
      if (req.url.find("/items/od-f1/content") != std::string::npos) {
        content_302_calls++;
        resp.status = 302;
        resp.headers.push_back(
            {"Location", "https://cdn.example/fresh?sig=2"});
        return 0;
      }
      if (req.url == "https://cdn.example/prepop?sig=1") {
        if (!header_value(req.headers, "Authorization").empty()) {
          saw_cdn_auth = true;
        }
        cdn1_calls++;
        if (expire_cdn1) {
          resp.status = 401;
          return 0;
        }
        resp.status = 206;
        resp.body = "01234";
        return 0;
      }
      if (req.url == "https://cdn.example/fresh?sig=2") {
        if (!header_value(req.headers, "Authorization").empty()) {
          saw_cdn_auth = true;
        }
        cdn2_calls++;
        resp.status = 206;
        resp.body = "56789";
        return 0;
      }
      resp.status = 404;
      return 0;
    };
  };

  auto api_vcpu0 = new_onedrive_api(
      cfg, tokens, std::make_unique<FakeHttpTransport>(make_handler()),
      dl_cache);
  auto api_vcpu1 = new_onedrive_api(
      cfg, tokens, std::make_unique<FakeHttpTransport>(make_handler()),
      dl_cache);

  // vCPU 0 resolves metadata -> pre-populates shared DownloadUrlCache.
  std::vector<DriveItem> matches;
  ASSERT_EQ(api_vcpu0->find_children("root-id", "file.bin", &matches), 0);
  ASSERT_EQ(matches.size(), 1u);

  // vCPU 1 downloads directly from CDN with ZERO /content 302 RTT!
  char buf[5] = {};
  struct iovec iov {
    buf, sizeof(buf)
  };
  IovecSink sink(&iov, 1);
  ASSERT_EQ(api_vcpu1->download(matches[0], 0, 5, &sink), 5);
  EXPECT_EQ(std::string(buf, 5), "01234");
  EXPECT_EQ(content_302_calls, 0);
  EXPECT_EQ(cdn1_calls, 1);
  EXPECT_FALSE(saw_cdn_auth);

  // When the pre-populated CDN URL expires (401), vCPU 0 refreshes via /content
  // 302 and updates the shared cache for vCPU 1.
  expire_cdn1 = true;
  sink.reset();
  ASSERT_EQ(api_vcpu0->download(matches[0], 5, 5, &sink), 5);
  EXPECT_EQ(std::string(buf, 5), "56789");
  EXPECT_EQ(content_302_calls, 1);
  EXPECT_EQ(cdn2_calls, 1);

  sink.reset();
  ASSERT_EQ(api_vcpu1->download(matches[0], 5, 5, &sink), 5);
  EXPECT_EQ(content_302_calls, 1);
  EXPECT_EQ(cdn2_calls, 2);
  EXPECT_FALSE(saw_cdn_auth);
}

TEST(CloudDriveApiTest, GoogleDriveSingleRttMultipartMediaAndExtendedThrottle) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;
  auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");

  int multipart_calls = 0;
  int media_calls = 0;
  int quota_403_calls = 0;
  int err500_calls = 0;
  std::string seen_multipart_body;
  std::string seen_media_body;

  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) {
        if (req.url.find("uploadType=multipart") != std::string::npos) {
          multipart_calls++;
          seen_multipart_body = req.body;
          EXPECT_EQ(req.method, HttpMethod::kPost);
          EXPECT_NE(header_value(req.headers, "Content-Type")
                        .find("multipart/related; boundary="),
                    std::string::npos);
          resp.status = 200;
          resp.body =
              R"({"id":"gd-m1","name":"small.bin","mimeType":"application/octet-stream","size":"5","modifiedTime":"2026-01-01T00:00:00Z","md5Checksum":"m1","parents":["root"]})";
          return 0;
        }
        if (req.url.find("uploadType=media") != std::string::npos) {
          media_calls++;
          seen_media_body = req.body;
          EXPECT_EQ(req.method, HttpMethod::kPatch);
          resp.status = 200;
          resp.body =
              R"({"id":"gd-m1","name":"small.bin","mimeType":"application/octet-stream","size":"7","modifiedTime":"2026-01-01T00:00:00Z","md5Checksum":"m2","parents":["root"]})";
          return 0;
        }
        if (req.url.find("/files/quota-item") != std::string::npos) {
          quota_403_calls++;
          if (quota_403_calls <= 7) {
            resp.status = 403;
            resp.body =
                R"({"error":{"code":403,"message":"Quota exceeded for quota metric 'Queries' and limit 'Queries per minute'","errors":[{"reason":"quotaExceeded"}]}})";
            return 0;
          }
          resp.status = 200;
          resp.body =
              R"({"id":"quota-item","name":"ok.txt","mimeType":"text/plain","size":"1","modifiedTime":"2026-01-01T00:00:00Z","md5Checksum":"ok","parents":["root"]})";
          return 0;
        }
        if (req.url.find("/files/storage-full") != std::string::npos) {
          resp.status = 403;
          resp.body =
              R"({"error":{"code":403,"message":"Drive storage full","errors":[{"reason":"storageQuotaExceeded"}]}})";
          return 0;
        }
        if (req.url.find("/files/always-500") != std::string::npos) {
          err500_calls++;
          resp.status = 500;
          resp.body = R"({"error":{"code":500,"message":"boom"}})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_google_drive_api(cfg, tokens, std::move(transport));
  // Default max_attempts=6 -> effective rate_limit_max_attempts=9, fast delays.
  RetryPolicy fast_policy;
  fast_policy.max_attempts = 6;
  fast_policy.base_delay_us = 1;
  fast_policy.max_delay_us = 10;
  static_cast<CloudApiBase *>(api.get())->set_retry_policy(fast_policy);

  // 1. Single-RTT multipart upload_new (non-empty and 0-byte).
  std::string payload = "hello";
  struct iovec iov {
    payload.data(), payload.size()
  };
  IovecUploadSource src(&iov, 1);
  DriveItem out;
  ASSERT_EQ(api->upload_new("root", "small.bin", &src, &out), 0);
  EXPECT_EQ(multipart_calls, 1);
  EXPECT_EQ(out.id, "gd-m1");
  EXPECT_NE(seen_multipart_body.find("\"name\":\"small.bin\""),
            std::string::npos);
  EXPECT_NE(seen_multipart_body.find("hello"), std::string::npos);

  struct iovec empty_iov {
    nullptr, 0
  };
  IovecUploadSource empty_src(&empty_iov, 1);
  ASSERT_EQ(api->upload_new("root", "empty.bin", &empty_src, &out), 0);
  EXPECT_EQ(multipart_calls, 2);

  // 2. Single-RTT media upload_replace.
  std::string updated = "updated";
  struct iovec iov2 {
    updated.data(), updated.size()
  };
  IovecUploadSource src2(&iov2, 1);
  ASSERT_EQ(api->upload_replace(out, &src2, &out), 0);
  EXPECT_EQ(media_calls, 1);
  EXPECT_EQ(seen_media_body, "updated");

  // 3. Extended rate-limit backoff: 7 consecutive 403 quotaExceeded succeed on
  //    attempt 8 (beyond normal max_attempts=6), while storageQuotaExceeded
  //    fails immediately (-ENOSPC) and HTTP 500 still stops at 6 attempts.
  DriveItem qitem;
  ASSERT_EQ(api->get_item("quota-item", &qitem), 0);
  EXPECT_EQ(quota_403_calls, 8);
  EXPECT_EQ(qitem.name, "ok.txt");

  EXPECT_EQ(api->get_item("storage-full", &qitem), -ENOSPC);
  EXPECT_LT(api->get_item("always-500", &qitem), 0);
  EXPECT_EQ(err500_calls, 6);
}

TEST(CloudDriveIdCacheTest, CompleteDirSnapshotAvoidsRemote404) {
  IdPathCache cache(60ULL * 1000 * 1000, 10ULL * 1000 * 1000);
  DriveItem got;

  // Before listing or mark_dir_complete, absent child is a cache miss.
  EXPECT_EQ(cache.lookup("/sub/new.bin", &got),
            IdPathCache::LookupStatus::kMiss);

  // mark_dir_complete (e.g. after mkdir) makes absent direct children resolve
  // negatively with zero remote calls.
  cache.mark_dir_complete("/sub");
  EXPECT_EQ(cache.lookup("/sub/new.bin", &got),
            IdPathCache::LookupStatus::kNegative);
  // Nested descendant under an unlisted subdir is still a miss.
  EXPECT_EQ(cache.lookup("/sub/nested/deep.bin", &got),
            IdPathCache::LookupStatus::kMiss);

  // Inserting a file transitions it to kHit while siblings remain kNegative.
  cache.put("/sub/new.bin", {"id1", "new.bin", "sub-id", false, 8, {}, "v1"});
  EXPECT_EQ(cache.lookup("/sub/new.bin", &got),
            IdPathCache::LookupStatus::kHit);
  EXPECT_EQ(cache.lookup("/sub/other.bin", &got),
            IdPathCache::LookupStatus::kNegative);

  // sync_dir_children refreshes membership and marks directory complete.
  cache.sync_dir_children(
      "/sub", {{"id2", "listed.bin", "sub-id", false, 4, {}, "v2"}});
  EXPECT_EQ(cache.lookup("/sub/listed.bin", &got),
            IdPathCache::LookupStatus::kHit);
  EXPECT_EQ(cache.lookup("/sub/new.bin", &got),
            IdPathCache::LookupStatus::kNegative);

  // erase_subtree clears directory completeness.
  cache.erase_subtree("/sub");
  EXPECT_EQ(cache.lookup("/sub/other.bin", &got),
            IdPathCache::LookupStatus::kMiss);
}

TEST(CloudDriveApiTest, OneDriveIfMatch412Simple4MiBFallbackAndRedirectCache) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.drive_id = "drv-1";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  TempDirGuard jguard("cd_od_r2_journal");
  auto shared = make_cloud_drive_shared(cfg, "", jguard.path());
  shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});
  shared->id_cache->put("/doc.bin",
                        {"od-doc", "doc.bin", "root-id", false, 5, {}, "c:v1"});

  int get_item_calls = 0;
  int put_content_calls = 0;
  int session_create_calls = 0;
  int hop1_calls = 0;
  int hop2_calls = 0;
  bool force_413 = false;
  bool saw_cdn_auth = false;
  std::string remote_ver = "c:v1";

  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) {
        if (req.method == HttpMethod::kGet &&
            req.url.find("/items/od-doc?") != std::string::npos) {
          get_item_calls++;
          resp.status = 200;
          resp.body = "{\"id\":\"od-doc\",\"name\":\"doc.bin\",\"size\":5,"
                      "\"file\":{},\"cTag\":\"" +
                      remote_ver +
                      "\",\"parentReference\":{\"id\":\"root-id\"},"
                      "\"@microsoft.graph.downloadUrl\":"
                      "\"https://hop1.example/dl?sig=1\"}";
          return 0;
        }
        if (req.method == HttpMethod::kPut &&
            req.url.find("/items/od-doc/content") != std::string::npos) {
          put_content_calls++;
          if (force_413) {
            resp.status = 413;
            resp.body = R"({"error":{"code":"requestEntityTooLarge"}})";
            return 0;
          }
          std::string ifm = header_value(req.headers, "If-Match");
          if (!ifm.empty() && ifm != remote_ver) {
            resp.status = 412;
            resp.body = R"({"error":{"code":"preconditionFailed"}})";
            return 0;
          }
          remote_ver = "c:v2";
          resp.status = 200;
          resp.body = R"({"id":"od-doc","name":"doc.bin","size":5,"file":{},"cTag":"c:v2","parentReference":{"id":"root-id"}})";
          return 0;
        }
        if (req.method == HttpMethod::kPost &&
            req.url.find("/items/od-doc/createUploadSession") !=
                std::string::npos) {
          session_create_calls++;
          resp.status = 200;
          resp.body = R"({"uploadUrl":"https://up.example/sess-413"})";
          return 0;
        }
        if (req.method == HttpMethod::kPut &&
            req.url == "https://up.example/sess-413") {
          remote_ver = "c:v3";
          resp.status = 200;
          resp.body = R"({"id":"od-doc","name":"doc.bin","size":4194304,"file":{},"cTag":"c:v3","parentReference":{"id":"root-id"}})";
          return 0;
        }
        if (req.url == "https://hop1.example/dl?sig=1") {
          hop1_calls++;
          if (!header_value(req.headers, "Authorization").empty()) {
            saw_cdn_auth = true;
          }
          resp.status = 302;
          resp.headers.push_back(
              {"Location", "https://hop2.sharepoint.example/blob?t=final"});
          return 0;
        }
        if (req.url == "https://hop2.sharepoint.example/blob?t=final") {
          hop2_calls++;
          if (!header_value(req.headers, "Authorization").empty()) {
            saw_cdn_auth = true;
          }
          resp.status = 206;
          resp.body = "hello";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                              shared->download_urls);
  ObjStoreOptions opts;
  CloudDriveStore store(shared, std::move(api), opts);

  // 1. Atomic If-Match upload_replace succeeds with ZERO pre-upload get_item().
  std::string body = "hello";
  int fd = ::open((jguard.path() + "/stage.bin").c_str(),
                  O_RDWR | O_CREAT | O_TRUNC, 0600);
  ASSERT_GE(fd, 0);
  DEFER(::close(fd));
  ASSERT_EQ(::pwrite(fd, body.data(), body.size(), 0), 5);
  std::string exp_v1 = "c:v1";
  std::string new_etag;
  ASSERT_EQ(store.put_object_from_fd("/doc.bin", fd, 0, 5, nullptr, &new_etag,
                                     &exp_v1),
            5);
  EXPECT_EQ(get_item_calls, 0);
  EXPECT_EQ(put_content_calls, 1);
  EXPECT_EQ(new_etag, "c:v2");

  // 2. Remote updates to c:v-remote; atomic If-Match fails with HTTP 412 ->
  //    -ESTALE, lazily queries remote version and preserves conflict journal.
  remote_ver = "c:v-remote";
  std::string exp_v2 = "c:v2";
  EXPECT_EQ(store.put_object_from_fd("/doc.bin", fd, 0, 5, nullptr, &new_etag,
                                     &exp_v2),
            -ESTALE);
  EXPECT_EQ(get_item_calls, 1);  // fetched lazily ONLY after 412 conflict
  auto jentries = shared->journal->list_entries();
  ASSERT_EQ(jentries.size(), 1u);
  EXPECT_EQ(jentries[0].state, JournalState::kConflict);
  EXPECT_EQ(jentries[0].remote_version, "c:v-remote");

  // 3. 4 MiB simple PUT hitting HTTP 413 automatically falls back to
  //    createUploadSession.
  force_413 = true;
  std::string four_mib(4 * 1024 * 1024, 'Z');
  struct iovec big_iov {
    four_mib.data(), four_mib.size()
  };
  IovecUploadSource big_src(&big_iov, 1);
  DriveItem item_out;
  DriveItem cur_doc{"od-doc", "doc.bin", "root-id", false, 5, {}, "c:v-remote"};
  ASSERT_EQ(store.api()->upload_replace(cur_doc, &big_src, &item_out), 0);
  EXPECT_EQ(session_create_calls, 1);
  EXPECT_EQ(item_out.version, "c:v3");

  // 4. Intermediate 302 redirect on downloadUrl (hop1 -> hop2) caches hop2 so
  //    subsequent Range GETs skip hop1 completely and never send Authorization.
  shared->download_urls->put("od-doc", "c:v3", "https://hop1.example/dl?sig=1");
  char rbuf[5] = {};
  struct iovec riov {
    rbuf, sizeof(rbuf)
  };
  IovecSink rsink(&riov, 1);
  ASSERT_EQ(store.api()->download(item_out, 0, 5, &rsink), 5);
  EXPECT_EQ(hop1_calls, 1);
  EXPECT_EQ(hop2_calls, 1);
  rsink.reset();
  ASSERT_EQ(store.api()->download(item_out, 0, 5, &rsink), 5);
  EXPECT_EQ(hop1_calls, 1);  // hop1 skipped on second Range GET!
  EXPECT_EQ(hop2_calls, 2);
  EXPECT_FALSE(saw_cdn_auth);
}

TEST(CloudDriveApiTest, BaiduWholeDirWarmupAndSingleFlightRedirectCache) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kBaidu;
  cfg.client_id = "bd-cid";
  cfg.client_secret = "bd-csec";
  cfg.refresh_token = "bd-rt";
  cfg.access_token = "bd-at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.api_base_url = "http://mock.bd";
  cfg.upload_base_url = "http://mock-up.bd";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);
  shared->id_cache->put("/", {"/", "/", "", true, 0, {}, ""});
  shared->id_cache->put("/dir", {"/dir", "dir", "/", true, 0, {}, ""});

  int list_calls = 0;
  int hop1_calls = 0;
  int hop2_calls = 0;
  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req, HttpResponse &resp) {
        if (req.url.find("method=list") != std::string::npos) {
          list_calls++;
          resp.status = 200;
          resp.body =
              R"({"errno":0,"list":[
                {"fs_id":101,"path":"/dir/f1.bin","server_filename":"f1.bin","isdir":0,"size":5,"mtime":1700000000,"md5":"m1"},
                {"fs_id":102,"path":"/dir/f2.bin","server_filename":"f2.bin","isdir":0,"size":5,"mtime":1700000000,"md5":"m2"}
              ]})";
          return 0;
        }
        if (req.url.find("method=filemetas") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"errno":0,"list":[{"fs_id":101,"dlink":"http://mock.bd/dlink?fid=101"}]})";
          return 0;
        }
        if (req.url.rfind("http://mock.bd/dlink", 0) == 0) {
          resp.status = 302;
          resp.headers.push_back({"Location", "http://hop1.bd/blob"});
          return 0;
        }
        if (req.url == "http://hop1.bd/blob") {
          hop1_calls++;
          resp.status = 302;
          resp.headers.push_back({"Location", "http://hop2.bd/final"});
          return 0;
        }
        if (req.url == "http://hop2.bd/final") {
          hop2_calls++;
          resp.status = 206;
          resp.body = "hello";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(transport),
                                 shared->download_urls);
  ObjStoreOptions opts;
  CloudDriveStore store(shared, std::move(api), opts);

  // 1. Single stat("/dir/f1.bin") populates sibling f2.bin AND marks /dir
  //    complete so f2.bin and absent f3.bin take 0 extra list calls.
  struct stat st {};
  std::string etag;
  ASSERT_EQ(store.stat("/dir/f1.bin", &st, &etag), 0);
  EXPECT_EQ(list_calls, 1);
  ASSERT_EQ(store.stat("/dir/f2.bin", &st, &etag), 0);
  EXPECT_EQ(list_calls, 1);
  EXPECT_EQ(store.stat("/dir/f3.bin", &st, &etag), -ENOENT);
  EXPECT_EQ(list_calls, 1);

  // 2. Secondary 302 redirect in Baidu ranged_get caches final CDN host so
  //    subsequent Range GETs skip hop1.
  char buf[5] = {};
  struct iovec iov {
    buf, sizeof(buf)
  };
  ASSERT_EQ(store.get_object_range("/dir/f1.bin", &iov, 1, 0), 5);
  EXPECT_EQ(hop1_calls, 1);
  EXPECT_EQ(hop2_calls, 1);
  ASSERT_EQ(store.get_object_range("/dir/f1.bin", &iov, 1, 0), 5);
  EXPECT_EQ(hop1_calls, 1);
  EXPECT_EQ(hop2_calls, 2);

  // 3. Single-flight lock contract on DownloadUrlCache.
  EXPECT_TRUE(shared->download_urls->try_begin_resolve("/dir/f2.bin"));
  EXPECT_FALSE(shared->download_urls->try_begin_resolve("/dir/f2.bin"));
  shared->download_urls->end_resolve("/dir/f2.bin");
  EXPECT_TRUE(shared->download_urls->try_begin_resolve("/dir/f2.bin"));
  shared->download_urls->end_resolve("/dir/f2.bin");
}

TEST(CloudDriveApiTest, OneDriveDeltaChangePollingAndResyncReset) {
  // Parsing change_poll_interval_sec > 0 auto-relaxes file_cache_ttl_sec to 300.
  CloudDriveConfig parsed;
  std::string err;
  ASSERT_EQ(
      parse_cloud_drive_config(
          R"({"provider":"onedrive","client_id":"cid","refresh_token":"rt","change_poll_interval_sec":30})",
          &parsed, &err),
      0)
      << err;
  EXPECT_EQ(parsed.change_poll_interval_sec, 30u);
  EXPECT_EQ(parsed.file_cache_ttl_sec, 300u);

  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.drive_id = "drv-1";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.change_poll_interval_sec = 30;
  cfg.file_cache_ttl_sec = 300;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);
  shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});
  shared->id_cache->put("/dir", {"dir-id", "dir", "root-id", true, 0, {}, ""});
  DriveItem f1{"f1-id", "a.txt", "dir-id", false, 10, {}, "c:v1"};
  DriveItem f2{"f2-id", "b.txt", "dir-id", false, 20, {}, "c:v1"};
  shared->id_cache->sync_dir_children("/dir", {f1, f2});
  shared->download_urls->put("f1-id", "c:v1", "https://cdn.example/f1");

  int list_children_calls = 0;
  int delta_poll_step = 0;
  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.url.find("/children") != std::string::npos) {
          list_children_calls++;
          resp.status = 200;
          resp.body = R"({"value":[]})";
          return 0;
        }
        if (req.url.find("/root/delta?token=latest") != std::string::npos) {
          resp.status = 200;
          resp.body =
              R"({"value":[],"@odata.deltaLink":"https://graph.microsoft.com/v1.0/drives/drv-1/root/delta?token=t1"})";
          return 0;
        }
        if (req.url.find("token=t1") != std::string::npos) {
          delta_poll_step++;
          resp.status = 200;
          // 1) f1 modified in place (size 99, c:v2)
          // 2) f2 renamed to b_renamed.txt
          // 3) new remote file c.txt added under dir-id
          resp.body = R"({
            "value": [
              {"id":"f1-id","name":"a.txt","size":99,"cTag":"c:v2","file":{},"parentReference":{"id":"dir-id"}},
              {"id":"f2-id","name":"b_renamed.txt","size":20,"cTag":"c:v1","file":{},"parentReference":{"id":"dir-id"}},
              {"id":"f3-id","name":"c.txt","size":7,"cTag":"c:v1","file":{},"parentReference":{"id":"dir-id"}}
            ],
            "@odata.deltaLink":"https://graph.microsoft.com/v1.0/drives/drv-1/root/delta?token=t2"
          })";
          return 0;
        }
        if (req.url.find("token=t2") != std::string::npos) {
          delta_poll_step++;
          resp.status = 200;
          // Delete c.txt remotely
          resp.body = R"({
            "value": [
              {"id":"f3-id","name":"c.txt","deleted":{"state":"deleted"},"parentReference":{"id":"dir-id"}}
            ],
            "@odata.deltaLink":"https://graph.microsoft.com/v1.0/drives/drv-1/root/delta?token=t3"
          })";
          return 0;
        }
        if (req.url.find("token=t3") != std::string::npos) {
          delta_poll_step++;
          // Simulate HTTP 410 resyncRequired!
          resp.status = 410;
          resp.body = R"({"error":{"code":"resyncRequired","message":"expired"}})";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                              shared->download_urls);
  ObjStoreOptions opts;
  CloudDriveStore store(shared, std::move(api), opts);

  // Cached complete dir serves list_dir with 0 remote RTTs when change polling
  // is enabled.
  ObjectList entries;
  ASSERT_EQ(store.list_dir("/dir", entries), 0);
  EXPECT_EQ(list_children_calls, 0);
  EXPECT_EQ(entries.size(), 2u);

  // First sync initializes delta token.
  std::vector<std::string> inval;
  ASSERT_EQ(store.sync_remote_changes(&inval, true), 0);
  EXPECT_TRUE(inval.empty());

  // Second sync fetches t1 -> t2: modify f1, rename f2, add f3.
  ASSERT_EQ(store.sync_remote_changes(&inval, true), 0);
  EXPECT_EQ(delta_poll_step, 1);
  DriveItem got;
  ASSERT_TRUE(shared->id_cache->get("/dir/a.txt", &got));
  EXPECT_EQ(got.size, 99u);
  EXPECT_EQ(got.version, "c:v2");
  // Stale download URL was evicted on modification.
  std::string dl_url;
  EXPECT_FALSE(shared->download_urls->get("f1-id", "c:v1", &dl_url));
  EXPECT_FALSE(shared->id_cache->get("/dir/b.txt", &got));
  ASSERT_TRUE(shared->id_cache->get("/dir/b_renamed.txt", &got));
  ASSERT_TRUE(shared->id_cache->get("/dir/c.txt", &got));
  EXPECT_EQ(got.size, 7u);

  // Third sync deletes f3.
  inval.clear();
  ASSERT_EQ(store.sync_remote_changes(&inval, true), 0);
  EXPECT_EQ(delta_poll_step, 2);
  EXPECT_FALSE(shared->id_cache->get("/dir/c.txt", &got));
  EXPECT_NE(std::find(inval.begin(), inval.end(), "/dir/c.txt"), inval.end());

  // Fourth sync gets HTTP 410 -> clears cache keeping "/" and re-inits token.
  inval.clear();
  ASSERT_EQ(store.sync_remote_changes(&inval, true), 0);
  EXPECT_EQ(delta_poll_step, 3);
  EXPECT_NE(std::find(inval.begin(), inval.end(), "/"), inval.end());
  EXPECT_TRUE(shared->id_cache->get("/", &got));
  EXPECT_FALSE(shared->id_cache->get("/dir/a.txt", &got));
}

TEST(CloudDriveApiTest, GoogleDriveChangesFeedPollingAndReset) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.change_poll_interval_sec = 30;
  cfg.file_cache_ttl_sec = 300;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg);
  shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});
  shared->id_cache->put("/sub", {"sub-id", "sub", "root-id", true, 0, {}, ""});
  DriveItem f1{"gd-1", "doc.txt", "sub-id", false, 5, {}, "md5-1"};
  shared->id_cache->sync_dir_children("/sub", {f1});

  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.url.find("/changes/startPageToken") != std::string::npos) {
          resp.status = 200;
          resp.body = R"({"startPageToken":"100"})";
          return 0;
        }
        if (req.url.find("pageToken=100") != std::string::npos) {
          resp.status = 200;
          resp.body = R"({
            "nextPageToken": "101",
            "changes": [
              {"fileId":"gd-1","removed":false,"file":{"id":"gd-1","name":"doc.txt","mimeType":"text/plain","size":"42","md5Checksum":"md5-2","parents":["sub-id"],"trashed":false}}
            ]
          })";
          return 0;
        }
        if (req.url.find("pageToken=101") != std::string::npos) {
          resp.status = 200;
          resp.body = R"({
            "newStartPageToken": "102",
            "changes": [
              {"fileId":"gd-new","removed":false,"file":{"id":"gd-new","name":"added.txt","mimeType":"text/plain","size":"3","md5Checksum":"md5-3","parents":["sub-id"],"trashed":false}}
            ]
          })";
          return 0;
        }
        if (req.url.find("pageToken=102") != std::string::npos) {
          resp.status = 200;
          resp.body = R"({
            "newStartPageToken": "103",
            "changes": [
              {"fileId":"gd-1","removed":false,"file":{"id":"gd-1","name":"doc.txt","parents":["sub-id"],"trashed":true}}
            ]
          })";
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
  ObjStoreOptions opts;
  CloudDriveStore store(shared, std::move(api), opts);

  ASSERT_EQ(store.sync_remote_changes(nullptr, true), 0);  // init -> 100
  std::vector<std::string> inval;
  ASSERT_EQ(store.sync_remote_changes(&inval, true), 0);  // 100 -> 101 -> 102
  // Because Google Drive allows duplicate names, modified cached item and
  // complete_dir snapshot on /sub are invalidated cleanly.
  EXPECT_EQ(shared->id_cache->lookup("/sub/doc.txt", nullptr),
            IdPathCache::LookupStatus::kMiss);
  EXPECT_EQ(shared->id_cache->lookup("/sub/added.txt", nullptr),
            IdPathCache::LookupStatus::kMiss);
  EXPECT_FALSE(inval.empty());

  // Re-cache gd-1 then confirm trashed=true removes it on token 102 -> 103.
  shared->id_cache->put("/sub/doc.txt", f1);
  inval.clear();
  ASSERT_EQ(store.sync_remote_changes(&inval, true), 0);
  EXPECT_EQ(shared->id_cache->lookup("/sub/doc.txt", nullptr),
            IdPathCache::LookupStatus::kMiss);
  EXPECT_NE(std::find(inval.begin(), inval.end(), "/sub/doc.txt"), inval.end());
}

TEST(CloudDriveApiTest, AsyncWritebackReadYourOwnWritesOverwriteDeleteAndDrain) {
  TempDirGuard jguard("cd_async_wb_unit");
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.drive_id = "drv-1";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.journal_dir = jguard.path();
  cfg.async_writeback = true;
  cfg.async_writeback_concurrency = 2;
  cfg.async_writeback_flush_on_unmount_sec = 10;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg, "", jguard.path());
  ASSERT_NE(shared->journal, nullptr);
  shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});
  shared->id_cache->put("/dir", {"dir-id", "dir", "root-id", true, 0, {}, ""});
  shared->id_cache->mark_dir_complete("/dir");

  int upload_calls = 0;
  int download_calls = 0;
  int delete_calls = 0;
  std::string uploaded_body;
  auto transport = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.method == HttpMethod::kPut &&
            req.url.find(":/a.txt:/content") != std::string::npos) {
          upload_calls++;
          uploaded_body = req.body;
          resp.status = 200;
          resp.body = R"({"id":"od-a","name":"a.txt","size":)" +
                      std::to_string(req.body.size()) +
                      R"(,"cTag":"c:remote-1","file":{},"parentReference":{"id":"dir-id"}})";
          return 0;
        }
        if (req.method == HttpMethod::kGet &&
            req.url.find("/children") != std::string::npos) {
          resp.status = 200;
          resp.body = R"({"value":[]})";
          return 0;
        }
        if (req.method == HttpMethod::kGet &&
            req.url.find("/content") != std::string::npos) {
          download_calls++;
          resp.status = 404;
          return 0;
        }
        if (req.method == HttpMethod::kDelete) {
          delete_calls++;
          resp.status = 204;
          return 0;
        }
        resp.status = 404;
        return 0;
      });

  auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                              shared->download_urls);
  ObjStoreOptions opts;
  CloudDriveStore store(shared, std::move(api), opts);

  // 1. Write /dir/a.txt asynchronously -> 0 remote upload calls synchronously!
  std::string v1 = "hello async";
  struct iovec wiov1 {
    const_cast<char *>(v1.data()), v1.size()
  };
  std::string etag1;
  ASSERT_EQ(store.put_object("/dir/a.txt", &wiov1, 1, nullptr, 0644, &etag1),
            static_cast<ssize_t>(v1.size()));
  EXPECT_EQ(upload_calls, 0);
  EXPECT_EQ(etag1.rfind("local:", 0), 0u);
  EXPECT_EQ(shared->journal->active_count(), 1u);

  // 2. Immediate Read-Your-Own-Writes: stat, head_object, list_dir, range read.
  struct stat st {};
  std::string stat_etag;
  ASSERT_EQ(store.stat("/dir/a.txt", &st, &stat_etag), 0);
  EXPECT_EQ(st.st_size, static_cast<off_t>(v1.size()));
  EXPECT_EQ(stat_etag, etag1);

  ObjHeaderMeta meta;
  ASSERT_EQ(store.head_object("/dir/a.txt", meta), 0);
  EXPECT_EQ(meta.size, v1.size());

  ObjectList listing;
  ASSERT_EQ(store.list_dir("/dir", listing), 0);
  ASSERT_EQ(listing.size(), 1u);
  EXPECT_EQ(listing[0].name(), "a.txt");
  EXPECT_EQ(listing[0].size(), v1.size());

  std::string rbuf(v1.size(), '\0');
  struct iovec riov {
    rbuf.data(), rbuf.size()
  };
  ASSERT_EQ(store.get_object_range("/dir/a.txt", &riov, 1, 0),
            static_cast<ssize_t>(v1.size()));
  EXPECT_EQ(rbuf, v1);
  EXPECT_EQ(download_calls, 0);

  // 3. Rapid overwrite passing synthetic local etag supersedes cleanly without
  //    false -ESTALE.
  std::string v2 = "v2-payload-12345";
  int tmp_fd = ::open((jguard.path() + "/v2.tmp").c_str(),
                      O_RDWR | O_CREAT | O_TRUNC, 0600);
  ASSERT_GE(tmp_fd, 0);
  DEFER(::close(tmp_fd));
  ASSERT_EQ(::write(tmp_fd, v2.data(), v2.size()),
            static_cast<ssize_t>(v2.size()));
  std::string etag2;
  ASSERT_EQ(store.put_object_from_fd("/dir/a.txt", tmp_fd, 0, v2.size(),
                                     nullptr, &etag2, &etag1),
            static_cast<ssize_t>(v2.size()));
  EXPECT_EQ(upload_calls, 0);
  EXPECT_EQ(shared->journal->active_count(), 1u);

  std::string rbuf2(v2.size(), '\0');
  struct iovec riov2 {
    rbuf2.data(), rbuf2.size()
  };
  ASSERT_EQ(store.get_object_range("/dir/a.txt", &riov2, 1, 0),
            static_cast<ssize_t>(v2.size()));
  EXPECT_EQ(rbuf2, v2);

  // 4. Write & delete a temp file before upload: 0 remote delete/upload calls.
  std::string tmp_body = "ephemeral";
  struct iovec tiov {
    const_cast<char *>(tmp_body.data()), tmp_body.size()
  };
  ASSERT_EQ(store.put_object("/dir/temp.txt", &tiov, 1),
            static_cast<ssize_t>(tmp_body.size()));
  ASSERT_EQ(store.delete_object("/dir/temp.txt"), 0);
  EXPECT_EQ(delete_calls, 0);
  EXPECT_EQ(store.stat("/dir/temp.txt", &st, nullptr), -ENOENT);

  // 5. Graceful unmount drain commits only v2 to the cloud once.
  ASSERT_EQ(store.flush_background_work(true), 0);
  EXPECT_EQ(upload_calls, 1);
  EXPECT_EQ(uploaded_body, v2);
  EXPECT_EQ(shared->journal->active_count(), 0u);
  DriveItem committed;
  ASSERT_TRUE(shared->id_cache->get("/dir/a.txt", &committed));
  EXPECT_EQ(committed.id, "od-a");
  EXPECT_EQ(committed.version, "c:remote-1");
}

TEST(CloudDriveMockServerTest, AsyncWritebackConcurrentWorkersAndGracefulUnmount) {
  INIT_PHOTON();
  MockCloudHttpServer server(Provider::kOneDrive);
  uint16_t port = server.start();
  ASSERT_NE(port, 0);
  TempDirGuard staging("cd_e2e_async_wb");
  std::string jdir = staging.path() + "/journal";

  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "test-cid";
  cfg.refresh_token = "test-rt";
  cfg.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
  cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port) + "/v1.0";
  cfg.tls_verify = false;
  cfg.journal_dir = jdir;
  cfg.async_writeback = true;
  cfg.async_writeback_concurrency = 4;
  cfg.async_writeback_flush_on_unmount_sec = 15;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  ObjStoreOptions store_opts;
  store_opts.request_timeout_us = 10ULL * 1000 * 1000;
  store_opts.cloud_drive_shared =
      make_cloud_drive_shared(cfg, "", staging.path());
  auto shared = store_opts.cloud_drive_shared;

  {
    auto mounted = std::make_unique<MountedCloudFs>();
    mounted->bg_env = std::make_unique<BGVCpuObjStoreEnv>();
    auto *executor = new photon::Executor(OSSFS_EVENT_ENGINE,
                                          photon::INIT_IO_NONE, {},
                                          EXECUTOR_QUEUE_OPTION);
    IObjStore *store = executor->perform(
        [&]() { return new_obj_store("", "", store_opts); });
    mounted->executor = executor;
    mounted->store = static_cast<CloudDriveStore *>(store);
    mounted->bg_env->add_obj_store_env(executor, store);

    OssFsOptions fs_opts;
    fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
    fs_opts.temp_dir = staging.path();
    fs_opts.temp_dir_free_bytes = 64ULL * 1024 * 1024;
    fs_opts.attr_timeout = 1;
    fs_opts.enable_admin_server = false;
    fs_opts.allow_rename_dir = true;
    fs_opts.rmdir_complete_empty_check = true;
    fs_opts.prefetch_concurrency = 0;

    BackgroundVCpuEnv bg{};
    bg.bg_obj_store_env = mounted->bg_env.get();
    mounted->fs = std::make_unique<OssFs>(fs_opts, bg);
    ASSERT_EQ(mounted->fs->init(), 0);

    // Write 6 files of 128 KiB each; immediate read-back must succeed.
    for (int i = 0; i < 6; i++) {
      std::string fname = "async_" + std::to_string(i) + ".bin";
      std::string data(128 * 1024, static_cast<char>('A' + i));
      uint64_t nid = 0;
      struct stat st {};
      void *fh = nullptr;
      ASSERT_EQ(mounted->fs->creat(kMountPointNodeId, fname,
                                   O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0, 0,
                                   &nid, &st, &fh),
                0);
      struct fuse_bufvec bv = FUSE_BUFVEC_INIT(data.size());
      bv.buf[0].mem = const_cast<char *>(data.data());
      ASSERT_EQ(mounted->fs->write_buf(nid, fh, &bv, 0),
                static_cast<ssize_t>(data.size()));
      ASSERT_EQ(mounted->fs->fsync(nid, fh, 0), 0);
      ASSERT_EQ(mounted->fs->release(nid, fh), 0);
      EXPECT_EQ(read_fs_file(mounted->fs.get(), nid, data.size()), data);
    }

    // Rename async_5.bin -> async_renamed.bin (drains pending cleanly first).
    ASSERT_EQ(mounted->fs->rename(kMountPointNodeId, "async_5.bin",
                                  kMountPointNodeId, "async_renamed.bin", 0),
              0);
    // ~OssFs() invokes flush_background_work(true), draining all workers!
  }

  EXPECT_EQ(shared->journal->active_count(), 0u);
  for (int i = 0; i < 5; i++) {
    std::string fname = "async_" + std::to_string(i) + ".bin";
    std::string expected(128 * 1024, static_cast<char>('A' + i));
    EXPECT_EQ(server.count_nodes_named("root-id", fname), 1);
    EXPECT_EQ(server.get_single_node_data_named("root-id", fname), expected);
  }
  EXPECT_EQ(server.count_nodes_named("root-id", "async_5.bin"), 0);
  EXPECT_EQ(server.count_nodes_named("root-id", "async_renamed.bin"), 1);
  EXPECT_EQ(server.get_single_node_data_named("root-id", "async_renamed.bin"),
            std::string(128 * 1024, 'F'));
}

TEST(CloudDriveIdCacheTest, PersistentSnapshotRoundtripCrcAndDeltaResume) {
  TempDirGuard tmp("cd_meta_snap");
  std::string snap_path = tmp.path() + "/meta_cache.bin";

  // 1. Populate cache, save snapshot with mode 0600, verify reload + complete
  //    dir listing without any remote RTTs.
  IdPathCache c1(300ULL * 1000000, 60ULL * 1000000);
  c1.put("/", {"root-id", "root", "", true, 0, {}, ""});
  c1.put("/sub", {"sub-id", "sub", "root-id", true, 0, {}, ""});
  DriveItem f1{"f1-id", "a.bin", "sub-id", false, 4096, {1700000000, 0}, "v1"};
  DriveItem f2{"f2-id", "b.bin", "sub-id", false, 8192, {1700000001, 0}, "v2"};
  c1.sync_dir_children("/sub", {f1, f2});
  // Synthetic local async entry must NOT be persisted in meta snapshot.
  c1.put("/sub/unsynced.bin",
         {"", "unsynced.bin", "sub-id", false, 10, {}, "local:abcdef"});
  ASSERT_EQ(c1.save_snapshot(snap_path, Provider::kOneDrive, "scope-1",
                             "https://graph.example/delta?token=t9"),
            0);

  struct stat st {};
  ASSERT_EQ(::stat(snap_path.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600u);

  IdPathCache c2(300ULL * 1000000, 60ULL * 1000000);
  std::string tok;
  int loaded = c2.load_snapshot(snap_path, Provider::kOneDrive, "scope-1",
                                3600, true, &tok);
  EXPECT_EQ(loaded, 4);  // /, /sub, /sub/a.bin, /sub/b.bin (unsynced skipped)
  EXPECT_EQ(tok, "https://graph.example/delta?token=t9");

  DriveItem got;
  ASSERT_TRUE(c2.get("/sub/a.bin", &got));
  EXPECT_EQ(got.id, "f1-id");
  EXPECT_EQ(got.size, 4096u);
  EXPECT_EQ(got.version, "v1");
  EXPECT_FALSE(c2.get("/sub/unsynced.bin", &got));

  std::vector<DriveItem> listed;
  ASSERT_TRUE(c2.list_complete_dir("/sub", &listed));
  EXPECT_EQ(listed.size(), 2u);

  // Reverse index works immediately after reload (for delta catch-up)!
  DriveChange ch;
  ch.item_id = "f2-id";
  ch.parent_id = "sub-id";
  ch.deleted = true;
  std::vector<std::string> inval;
  c2.apply_remote_change(ch, false, &inval);
  EXPECT_FALSE(c2.get("/sub/b.bin", &got));
  EXPECT_NE(std::find(inval.begin(), inval.end(), "/sub/b.bin"), inval.end());

  // 2. Scope mismatch and byte corruption are rejected cleanly.
  IdPathCache c3(300ULL * 1000000, 60ULL * 1000000);
  EXPECT_LT(
      c3.load_snapshot(snap_path, Provider::kOneDrive, "wrong-scope", 3600,
                       true, &tok),
      0);
  {
    int fd = ::open(snap_path.c_str(), O_RDWR);
    ASSERT_GE(fd, 0);
    char b = 0;
    ASSERT_EQ(::pread(fd, &b, 1, 20), 1);
    b ^= 0xFF;
    ASSERT_EQ(::pwrite(fd, &b, 1, 20), 1);
    ::close(fd);
  }
  EXPECT_LT(c3.load_snapshot(snap_path, Provider::kOneDrive, "scope-1", 3600,
                             true, &tok),
            0);
}

TEST(CloudDriveApiTest, ColdRestartLoadsMetaSnapshotAndResumesDelta) {
  TempDirGuard tmp("cd_meta_restart");
  std::string snap_path = tmp.path() + "/meta_cache.bin";

  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.drive_id = "drv-1";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.change_poll_interval_sec = 30;
  cfg.file_cache_ttl_sec = 300;
  cfg.persist_meta_cache = true;
  cfg.meta_cache_path = snap_path;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  // Mount #1: list /dir, init delta token (t1), unmount -> saves snapshot.
  {
    auto shared = make_cloud_drive_shared(cfg);
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/root/delta?token=latest") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"value":[],"@odata.deltaLink":"https://graph.microsoft.com/v1.0/drives/drv-1/root/delta?token=t1"})";
            return 0;
          }
          if (req.url.find("/items/dir-id/children") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"value":[{"id":"f1-id","name":"keep.txt","size":100,"cTag":"c:1","file":{},"parentReference":{"id":"dir-id"}}]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});
    shared->id_cache->put("/dir", {"dir-id", "dir", "root-id", true, 0, {}, ""});
    ObjectList entries;
    ASSERT_EQ(store.list_dir("/dir", entries), 0);
    ASSERT_EQ(entries.size(), 1u);
    ASSERT_EQ(store.sync_remote_changes(nullptr, true), 0);
    ASSERT_EQ(store.flush_background_work(true), 0);
  }

  // Mount #2 (cold restart): loads snapshot + token=t1, catches up offline
  // edit (keep.txt -> size 200) via 1 delta RTT, and serves stat + list_dir
  // with 0 list_children calls!
  int list_children_calls = 0;
  int delta_resume_calls = 0;
  {
    auto shared = make_cloud_drive_shared(cfg);
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("token=t1") != std::string::npos) {
            delta_resume_calls++;
            resp.status = 200;
            resp.body = R"({
              "value": [
                {"id":"f1-id","name":"keep.txt","size":200,"cTag":"c:2","file":{},"parentReference":{"id":"dir-id"}}
              ],
              "@odata.deltaLink":"https://graph.microsoft.com/v1.0/drives/drv-1/root/delta?token=t2"
            })";
            return 0;
          }
          if (req.url.find("/children") != std::string::npos) {
            list_children_calls++;
            resp.status = 200;
            resp.body = R"({"value":[]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    ASSERT_EQ(store.sync_remote_changes(nullptr, true), 0);
    EXPECT_EQ(delta_resume_calls, 1);

    struct stat st {};
    std::string etag;
    ASSERT_EQ(store.stat("/dir/keep.txt", &st, &etag), 0);
    EXPECT_EQ(st.st_size, 200);
    EXPECT_EQ(etag, "c:2");

    ObjectList entries;
    ASSERT_EQ(store.list_dir("/dir", entries), 0);
    EXPECT_EQ(list_children_calls, 0);
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(entries[0].size(), 200u);
  }
}

TEST(CloudDriveApiTest, QuotaStatfsAllThreeProviders) {
  auto check_provider = [](Provider p, const std::string &expected_url_part,
                           const std::string &resp_body, uint64_t exp_total,
                           uint64_t exp_free) {
    CloudDriveConfig cfg;
    cfg.provider = p;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    if (p == Provider::kOneDrive) cfg.drive_id = "drv-1";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;
    auto shared = make_cloud_drive_shared(cfg);

    int calls = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find(expected_url_part) != std::string::npos) {
            calls++;
            resp.status = 200;
            resp.body = resp_body;
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    std::unique_ptr<ICloudDriveApi> api;
    if (p == Provider::kOneDrive) {
      api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                             shared->download_urls);
    } else if (p == Provider::kGoogleDrive) {
      api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    } else {
      api = new_baidu_drive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls);
    }
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    struct statvfs st1 {}, st2 {};
    ASSERT_EQ(store.statfs(&st1), 0);
    EXPECT_EQ(calls, 1);
    EXPECT_EQ(static_cast<uint64_t>(st1.f_blocks) * st1.f_frsize,
              exp_total / 0x2000 * 0x2000);
    EXPECT_EQ(static_cast<uint64_t>(st1.f_bfree) * st1.f_frsize,
              exp_free / 0x2000 * 0x2000);
    // Second call within 60s TTL serves from cache (0 extra RPCs).
    ASSERT_EQ(store.statfs(&st2), 0);
    EXPECT_EQ(calls, 1);
    EXPECT_EQ(st2.f_blocks, st1.f_blocks);
    EXPECT_EQ(st2.f_bfree, st1.f_bfree);
  };

  check_provider(Provider::kOneDrive, "/drives/drv-1?$select=quota",
                 R"({"quota":{"total":1099511627776,"used":10737418240,"remaining":1088774209536}})",
                 1099511627776ULL, 1088774209536ULL);
  check_provider(Provider::kGoogleDrive, "/about?fields=storageQuota",
                 R"({"storageQuota":{"limit":"16106127360","usage":"4294967296"}})",
                 16106127360ULL, 16106127360ULL - 4294967296ULL);
  check_provider(Provider::kBaidu, "/api/quota?checkfree=1&checkexpire=1",
                 R"({"errno":0,"total":5497558138880,"used":53687091200})",
                 5497558138880ULL, 5497558138880ULL - 53687091200ULL);
}

TEST(CloudDriveApiTest, SetTimesAndCopyObjectAllThreeProviders) {
  // 1. OneDrive: set_mtime PATCH + copy 202 monitorUrl polling without auth.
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
    shared->id_cache->put(
        "/src.bin", {"id-src", "src.bin", "root-id", false, 1234, {}, "c:1"});

    std::string patch_body;
    int poll_count = 0;
    bool monitor_got_auth = false;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/items/id-src") != std::string::npos) {
            patch_body = req.body;
            resp.status = 200;
            resp.body =
                R"({"id":"id-src","name":"src.bin","size":1234,"cTag":"c:1","lastModifiedDateTime":"2025-05-06T07:08:09Z","file":{},"parentReference":{"id":"root-id"}})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/items/id-src/copy") != std::string::npos) {
            resp.status = 202;
            resp.headers.push_back(
                {"Location", "https://monitor.example/copy-job-1"});
            return 0;
          }
          if (req.url == "https://monitor.example/copy-job-1") {
            if (!header_value(req.headers, "Authorization").empty()) {
              monitor_got_auth = true;
            }
            poll_count++;
            resp.status = 200;
            resp.body = (poll_count == 1)
                            ? R"({"status":"inProgress","percentageComplete":50})"
                            : R"({"status":"completed","resourceId":"id-dst"})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/items/id-dst") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"id-dst","name":"dst.bin","size":1234,"cTag":"c:2","file":{},"parentReference":{"id":"root-id"}})";
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find(":/dst.bin:") != std::string::npos) {
            resp.status = 404;
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_onedrive_api(cfg, shared->tokens, std::move(transport),
                                shared->download_urls);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    struct timespec target_mt {};
    ASSERT_TRUE(parse_rfc3339("2025-05-06T07:08:09Z", &target_mt));
    ASSERT_EQ(store.set_times("/src.bin", target_mt.tv_sec * 1000LL, 0), 0);
    EXPECT_NE(patch_body.find("2025-05-06T07:08:09Z"), std::string::npos);

    ASSERT_EQ(store.copy_object("/src.bin", "/dst.bin"), 0);
    EXPECT_EQ(poll_count, 2);
    EXPECT_FALSE(monitor_got_auth);
    DriveItem dst;
    ASSERT_TRUE(shared->id_cache->get("/dst.bin", &dst));
    EXPECT_EQ(dst.id, "id-dst");
    EXPECT_EQ(dst.size, 1234u);
  }

  // 2. Google Drive: set_mtime PATCH + 1-RTT /copy + existing dst removal.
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
    shared->id_cache->put(
        "/src.bin", {"gd-src", "src.bin", "root-id", false, 2048, {}, "m1"});

    std::string patch_body;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPatch &&
              req.url.find("/files/gd-src") != std::string::npos) {
            patch_body = req.body;
            resp.status = 200;
            resp.body =
                R"({"id":"gd-src","name":"src.bin","mimeType":"application/octet-stream","size":"2048","modifiedTime":"2025-01-02T03:04:05Z","md5Checksum":"m1","parents":["root-id"]})";
            return 0;
          }
          if (req.method == HttpMethod::kPost &&
              req.url.find("/files/gd-src/copy") != std::string::npos) {
            resp.status = 200;
            resp.body =
                R"({"id":"gd-dst","name":"dst.bin","mimeType":"application/octet-stream","size":"2048","modifiedTime":"2025-01-02T03:04:05Z","md5Checksum":"m1","parents":["root-id"]})";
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

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport));
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    struct timespec target_mt {};
    ASSERT_TRUE(parse_rfc3339("2025-01-02T03:04:05Z", &target_mt));
    ASSERT_EQ(store.set_times("/src.bin", target_mt.tv_sec * 1000LL, 0), 0);
    EXPECT_NE(patch_body.find("2025-01-02T03:04:05Z"), std::string::npos);

    ASSERT_EQ(store.copy_object("/src.bin", "/dst.bin"), 0);
    DriveItem dst;
    ASSERT_TRUE(shared->id_cache->get("/dst.bin", &dst));
    EXPECT_EQ(dst.id, "gd-dst");
    EXPECT_EQ(dst.size, 2048u);
  }

  // 3. Baidu: set_times returns -ENOTSUP, local_mtime sent on upload, copy uses
  //    filemanager?opera=copy.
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
    shared->id_cache->put(
        "/src.bin", {"/src.bin", "src.bin", "/", false, 512, {}, "md5a", 42});

    std::string copy_body;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("method=list") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"errno":0,"list":[]})";
            return 0;
          }
          if (req.url.find("opera=copy") != std::string::npos) {
            copy_body = req.body;
            resp.status = 200;
            resp.body = R"({"errno":0,"info":[{"errno":0}]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(transport),
                                   shared->download_urls);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});
    EXPECT_EQ(store.set_times("/src.bin", 1700000000000LL, 0), -ENOTSUP);
    ASSERT_EQ(store.copy_object("/src.bin", "/dst.bin"), 0);
    EXPECT_NE(copy_body.find("dst.bin"), std::string::npos);
    DriveItem dst;
    ASSERT_TRUE(shared->id_cache->get("/dst.bin", &dst));
    EXPECT_EQ(dst.id, "/dst.bin");
    EXPECT_EQ(dst.size, 512u);
  }
}


TEST(CloudDriveApiTest, GoogleDriveSelfEchoSuppressesCacheStormAndPreservesReadCache) {
  // 1. Unit tests for IdPathCache::apply_remote_change self-echo suppression
  //    and same-path directory subtree preservation on provider_allows_dups.
  IdPathCache cache(300ULL * 1000000, 60ULL * 1000000);
  DriveItem root{"root-id", "", "", true, 0, {1700000000, 0}, "1"};
  DriveItem dir{"dir-id", "dir", "root-id", true, 0, {1700000001, 0}, "1"};
  dir.all_parents = {"root-id"};
  DriveItem keep{"f1-id", "keep.txt", "dir-id", false, 128, {1700000002, 500000000},
                 "md5-v1"};
  keep.content_hash = "md5-v1";
  keep.all_parents = {"dir-id"};
  DriveItem dup{"f2-id", "dup~f2-id.txt", "dir-id", false, 64, {1700000003, 0},
                "md5-dup"};
  dup.content_hash = "md5-dup";
  dup.all_parents = {"dir-id"};

  cache.put("/", root);
  cache.put("/dir", dir);
  cache.sync_dir_children("/dir", {keep, dup});

  // 1a. Exact file self-echo on Google Drive: returns false, zero eviction,
  //     complete_dirs_ preserved, invalidated_paths empty.
  {
    DriveChange ch;
    ch.item_id = keep.id;
    ch.parent_id = dir.id;
    ch.has_item = true;
    ch.item = keep;
    std::vector<std::string> inval;
    EXPECT_FALSE(cache.apply_remote_change(ch, /*provider_allows_dups=*/true, &inval));
    EXPECT_TRUE(inval.empty());
    DriveItem got;
    ASSERT_TRUE(cache.get("/dir/keep.txt", &got));
    EXPECT_EQ(got.version, "md5-v1");
    std::vector<DriveItem> listed;
    EXPECT_TRUE(cache.list_complete_dir("/dir", &listed));
    EXPECT_EQ(listed.size(), 2u);
  }

  // 1b. Exact directory self-echo on Google Drive: returns false, preserves
  //     complete_dirs_ and all cached children.
  {
    DriveChange ch;
    ch.item_id = dir.id;
    ch.parent_id = root.id;
    ch.has_item = true;
    ch.item = dir;
    std::vector<std::string> inval;
    EXPECT_FALSE(cache.apply_remote_change(ch, /*provider_allows_dups=*/true, &inval));
    EXPECT_TRUE(inval.empty());
    std::vector<DriveItem> listed;
    EXPECT_TRUE(cache.list_complete_dir("/dir", &listed));
    EXPECT_EQ(listed.size(), 2u);
  }

  // 1c. Same-path directory metadata update (version "1" -> "2"): updates dir
  //     in-place WITHOUT wiping cached child `/dir/keep.txt`.
  {
    DriveChange ch;
    ch.item_id = dir.id;
    ch.parent_id = root.id;
    ch.has_item = true;
    ch.item = dir;
    ch.item.version = "2";
    ch.item.mtime = {1700000010, 0};
    std::vector<std::string> inval;
    EXPECT_TRUE(cache.apply_remote_change(ch, /*provider_allows_dups=*/true, &inval));
    EXPECT_NE(std::find(inval.begin(), inval.end(), "/dir"), inval.end());
    DriveItem got_dir, got_child;
    ASSERT_TRUE(cache.get("/dir", &got_dir));
    EXPECT_EQ(got_dir.version, "2");
    ASSERT_TRUE(cache.get("/dir/keep.txt", &got_child));
    EXPECT_EQ(got_child.id, "f1-id");
  }

  // 1d. Disambiguated duplicate file MUST NOT match self-echo (remote name
  //     "dup.txt" != local disambiguated name "dup~f2-id.txt").
  {
    DriveChange ch;
    ch.item_id = dup.id;
    ch.parent_id = dir.id;
    ch.has_item = true;
    ch.item = dup;
    ch.item.name = "dup.txt";
    std::vector<std::string> inval;
    EXPECT_TRUE(cache.apply_remote_change(ch, /*provider_allows_dups=*/true, &inval));
    DriveItem got;
    EXPECT_FALSE(cache.get("/dir/dup~f2-id.txt", &got));
    EXPECT_NE(std::find(inval.begin(), inval.end(), "/dir/dup~f2-id.txt"), inval.end());
  }

  // 1e. Genuine remote modification (different version/md5): evicts file and
  //     reports invalidation path.
  {
    DriveChange ch;
    ch.item_id = keep.id;
    ch.parent_id = dir.id;
    ch.has_item = true;
    ch.item = keep;
    ch.item.version = "md5-v2";
    ch.item.content_hash = "md5-v2";
    ch.item.size = 256;
    std::vector<std::string> inval;
    EXPECT_TRUE(cache.apply_remote_change(ch, /*provider_allows_dups=*/true, &inval));
    DriveItem got;
    EXPECT_FALSE(cache.get("/dir/keep.txt", &got));
    EXPECT_NE(std::find(inval.begin(), inval.end(), "/dir/keep.txt"), inval.end());
  }

  // 2. CloudDriveStore::sync_remote_changes keeps SparseReadCache warm on
  //    Google Drive self-echo, and invalidates it on real remote edits.
  {
    TempDirGuard tmp("cd_gd_self_echo");
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.change_poll_interval_sec = 30;
    cfg.read_cache = true;
    cfg.read_cache_dir = tmp.path() + "/rc";
    cfg.read_cache_max_bytes = 16ULL * 1024 * 1024;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    ASSERT_NE(shared->read_cache, nullptr);
    int poll_step = 0;
    int download_calls = 0;
    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/changes/startPageToken") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"startPageToken":"100"})";
            return 0;
          }
          if (req.url.find("/changes?pageToken=100") != std::string::npos) {
            poll_step = 1;
            resp.status = 200;
            resp.body =
                R"({"newStartPageToken":"101","changes":[{"fileId":"gd-f1","removed":false,"file":{"id":"gd-f1","name":"warm.bin","mimeType":"application/octet-stream","size":"11","modifiedTime":"2026-12-26T02:00:00.000Z","md5Checksum":"abc123","version":"1","parents":["gd-dir"],"trashed":false}}]})";
            return 0;
          }
          if (req.url.find("/changes?pageToken=101") != std::string::npos) {
            poll_step = 2;
            resp.status = 200;
            resp.body =
                R"({"newStartPageToken":"102","changes":[{"fileId":"gd-f1","removed":false,"file":{"id":"gd-f1","name":"warm.bin","mimeType":"application/octet-stream","size":"11","modifiedTime":"2026-12-26T02:01:00.000Z","md5Checksum":"def456","version":"2","parents":["gd-dir"],"trashed":false}}]})";
            return 0;
          }
          if (req.url.find("alt=media") != std::string::npos) {
            download_calls++;
            resp.status = 200;
            resp.body = (poll_step < 2) ? "hello-world" : "updated-val";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                    shared->provider_shared);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    DriveItem gd_root{"gd-root", "", "", true, 0, {}, "1"};
    DriveItem gd_dir{"gd-dir", "dir", "gd-root", true, 0, {}, "1"};
    gd_dir.all_parents = {"gd-root"};
    DriveItem gd_file{"gd-f1", "warm.bin", "gd-dir", false, 11, {}, "abc123"};
    gd_file.content_hash = "abc123";
    gd_file.all_parents = {"gd-dir"};
    parse_rfc3339("2026-12-26T02:00:00.000Z", &gd_file.mtime);
    shared->id_cache->put("/", gd_root);
    shared->id_cache->put("/dir", gd_dir);
    shared->id_cache->put("/dir/warm.bin", gd_file);

    // Seed SparseReadCache via initial read.
    char buf[16] = {};
    struct iovec iov {
      buf, 11
    };
    ASSERT_EQ(store.get_object_range("/dir/warm.bin", &iov, 1, 0), 11);
    EXPECT_EQ(std::string(buf, 11), "hello-world");
    EXPECT_EQ(download_calls, 1);
    const std::string rc_key =
        SparseReadCache::make_key(Provider::kGoogleDrive, "gd-f1", "abc123");
    EXPECT_TRUE(shared->read_cache->has_range(rc_key, 11, 0, 11));

    // First sync initializes startPageToken=100; second sync polls self-echo.
    std::vector<std::string> inval;
    ASSERT_EQ(store.sync_remote_changes(&inval, true), 0);
    inval.clear();
    ASSERT_EQ(store.sync_remote_changes(&inval, true), 0);
    EXPECT_EQ(poll_step, 1);
    EXPECT_TRUE(inval.empty());
    DriveItem cached_after_echo;
    ASSERT_TRUE(shared->id_cache->get("/dir/warm.bin", &cached_after_echo));
    EXPECT_EQ(cached_after_echo.version, "abc123");
    EXPECT_TRUE(shared->read_cache->has_range(rc_key, 11, 0, 11));

    // Re-read MUST hit warm SparseReadCache (zero extra remote downloads).
    memset(buf, 0, sizeof(buf));
    ASSERT_EQ(store.get_object_range("/dir/warm.bin", &iov, 1, 0), 11);
    EXPECT_EQ(std::string(buf, 11), "hello-world");
    EXPECT_EQ(download_calls, 1);

    // Third sync polls a genuine remote content change -> evicts IdPathCache
    // and invalidates SparseReadCache.
    inval.clear();
    ASSERT_EQ(store.sync_remote_changes(&inval, true), 0);
    EXPECT_EQ(poll_step, 2);
    EXPECT_NE(std::find(inval.begin(), inval.end(), "/dir/warm.bin"), inval.end());
    EXPECT_FALSE(shared->id_cache->get("/dir/warm.bin", &cached_after_echo));
    EXPECT_FALSE(shared->read_cache->has_range(rc_key, 11, 0, 11));
  }
}

TEST(CloudDriveApiTest,
     UnlinkPreservesCompleteDirTwoLevelEnoentPreservesSubtreeAndAsyncUploadSeedsReadCache) {
  // 1. IdPathCache: erase_subtree(..., preserve_parent_complete=true) keeps
  //    parent complete_dirs_ while still clearing target's own complete_dirs_.
  {
    IdPathCache cache(300ULL * 1000000, 60ULL * 1000000);
    DriveItem root{"root-id", "", "", true, 0, {}, "1"};
    DriveItem gitdir{"git-id", ".git", "root-id", true, 0, {}, "1"};
    DriveItem head{"head-id", "HEAD", "git-id", false, 21, {}, "v-head"};
    DriveItem lock{"lock-id", "index.lock", "git-id", false, 0, {}, "v-lock"};
    DriveItem sub{"sub-id", "sub", "git-id", true, 0, {}, "1"};
    cache.put("/", root);
    cache.put("/.git", gitdir);
    cache.sync_dir_children("/.git", {head, lock, sub});
    cache.mark_dir_complete("/.git/sub");

    cache.erase_subtree("/.git/index.lock", /*preserve_parent_complete=*/true);
    DriveItem got;
    EXPECT_EQ(cache.lookup("/.git/index.lock", &got),
              IdPathCache::LookupStatus::kNegative);
    EXPECT_EQ(cache.lookup("/.git/rebase-merge", &got),
              IdPathCache::LookupStatus::kNegative);
    std::vector<DriveItem> listed;
    ASSERT_TRUE(cache.list_complete_dir("/.git", &listed));
    EXPECT_EQ(listed.size(), 2u);

    // Removing a subdirectory still clears that subdirectory's own
    // complete_dirs_ while keeping its parent complete.
    cache.erase_subtree("/.git/sub", /*preserve_parent_complete=*/true);
    EXPECT_EQ(cache.lookup("/.git/sub/child", &got),
              IdPathCache::LookupStatus::kMiss);
    EXPECT_EQ(cache.lookup("/.git/shallow", &got),
              IdPathCache::LookupStatus::kNegative);
  }

  // 2. Store-level on Google Drive:
  //    (a) Local unlink of non-disambiguated `.git/index.lock` preserves
  //        parent `complete_dirs_[".git"]` (0 remote RPCs on subsequent probes),
  //        whereas unlinking a disambiguated `dup~id.txt` still drops it.
  //    (b) Two-level missing probe `/.git/rebase-merge/interactive` on a
  //        non-complete dir does NOT wipe `/.git` subtree or re-walk from root.
  //    (c) Async writeback completion seeds SparseReadCache directly from the
  //        local journal fd so post-upload reads take 0 remote HTTP downloads.
  {
    TempDirGuard tmp("cd_three_bottlenecks");
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.access_token = "at";
    cfg.access_token_expiry = time(nullptr) + 3600;
    cfg.journal_dir = tmp.path() + "/jrn";
    cfg.read_cache = true;
    cfg.read_cache_dir = tmp.path() + "/rc";
    cfg.read_cache_max_bytes = 16ULL * 1024 * 1024;
    cfg.read_cache_block_size = 64ULL * 1024;
    cfg.async_writeback = true;
    cfg.async_writeback_delay_sec = 0;
    cfg.async_writeback_concurrency = 1;
    cfg.async_writeback_flush_on_unmount_sec = 10;
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg, "", tmp.path());
    ASSERT_NE(shared->read_cache, nullptr);

    const std::string payload(80000, 'S');
    const std::string payload_md5 = "f14270625ae498864d9544218ba23b44";
    int list_calls = 0;
    int upload_calls = 0;
    int download_calls = 0;
    int delete_calls = 0;

    auto transport = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.method == HttpMethod::kPost &&
              req.url.find("/upload/drive/v3/files") != std::string::npos) {
            upload_calls++;
            resp.status = 200;
            resp.body =
                R"({"id":"gd-seeded","name":"seeded.bin","mimeType":"application/octet-stream","size":")" +
                std::to_string(payload.size()) +
                R"(","modifiedTime":"2026-12-26T03:00:00.000Z","md5Checksum":")" +
                payload_md5 +
                R"(","version":"1","parents":["gd-dir"],"trashed":false})";
            return 0;
          }
          if (req.method == HttpMethod::kPatch &&
              req.body.find("\"trashed\":true") != std::string::npos) {
            delete_calls++;
            resp.status = 200;
            resp.body = R"({"id":"ok"})";
            return 0;
          }
          if (req.url.find("alt=media") != std::string::npos) {
            download_calls++;
            resp.status = 200;
            resp.body = payload;
            return 0;
          }
          if (req.method == HttpMethod::kGet &&
              req.url.find("/files?") != std::string::npos) {
            list_calls++;
            resp.status = 200;
            resp.body = R"({"files":[]})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });

    auto api = new_google_drive_api(cfg, shared->tokens, std::move(transport),
                                    shared->provider_shared);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    DriveItem gd_root{"gd-root", "", "", true, 0, {}, "1"};
    DriveItem gd_dir{"gd-dir", "dir", "gd-root", true, 0, {}, "1"};
    DriveItem gd_git{"gd-git", ".git", "gd-dir", true, 0, {}, "1"};
    DriveItem gd_head{"gd-head", "HEAD", "gd-git", false, 21, {}, "v-head"};
    DriveItem gd_dup{"gd-dup", "dup~gd-dup.txt", "gd-git", false, 4, {}, "v-dup"};
    shared->id_cache->put("/", gd_root);
    shared->id_cache->put("/dir", gd_dir);
    shared->id_cache->put("/dir/.git", gd_git);
    shared->id_cache->sync_dir_children("/dir/.git", {gd_head, gd_dup});

    // (a1) Create & immediately unlink unsynced `.git/index.lock`: 0 remote
    //      calls and `.git` stays complete!
    const std::string lock_body = "lock";
    struct iovec liov {
      const_cast<char *>(lock_body.data()), lock_body.size()
    };
    ASSERT_EQ(store.put_object("/dir/.git/index.lock", &liov, 1),
              static_cast<ssize_t>(lock_body.size()));
    ASSERT_EQ(store.delete_object("/dir/.git/index.lock"), 0);
    EXPECT_EQ(delete_calls, 0);
    struct stat st {};
    EXPECT_EQ(store.stat("/dir/.git/shallow", &st, nullptr), -ENOENT);
    EXPECT_EQ(store.stat("/dir/.git/rebase-merge", &st, nullptr), -ENOENT);
    EXPECT_EQ(list_calls, 0);

    // (a2) Unlinking a disambiguated duplicate on Google Drive MUST still drop
    //      parent complete_dirs_ so sibling disambiguation can refresh.
    ASSERT_EQ(store.delete_object("/dir/.git/dup~gd-dup.txt"), 0);
    EXPECT_EQ(delete_calls, 1);
    std::vector<DriveItem> listed;
    EXPECT_FALSE(shared->id_cache->list_complete_dir("/dir/.git", &listed));

    // (b) Now `/dir/.git` is NOT complete_dir. Probing 2-level missing path
    //     `/dir/.git/rebase-merge/interactive` MUST issue only 1 child lookup
    //     and MUST NOT wipe `/dir/.git` or `/dir/.git/HEAD`!
    list_calls = 0;
    EXPECT_EQ(store.stat("/dir/.git/rebase-merge/interactive", &st, nullptr),
              -ENOENT);
    EXPECT_EQ(list_calls, 1);
    DriveItem still_git, still_head;
    EXPECT_TRUE(shared->id_cache->get("/dir/.git", &still_git));
    EXPECT_TRUE(shared->id_cache->get("/dir/.git/HEAD", &still_head));

    // (c) Async upload completion seeds SparseReadCache directly from local
    //     journal fd (verified), so reading immediately after upload takes 0
    //     remote HTTP downloads!
    struct iovec piov {
      const_cast<char *>(payload.data()), payload.size()
    };
    ASSERT_EQ(store.put_object("/dir/seeded.bin", &piov, 1),
              static_cast<ssize_t>(payload.size()));
    ASSERT_EQ(store.flush_background_work(true), 0);
    EXPECT_EQ(upload_calls, 1);
    EXPECT_EQ(shared->journal->active_count(), 0u);

    const std::string rc_key = SparseReadCache::make_key(
        Provider::kGoogleDrive, "gd-seeded", payload_md5);
    EXPECT_TRUE(shared->read_cache->is_fully_cached(rc_key, payload.size()));
    EXPECT_TRUE(shared->read_cache->is_entry_verified(rc_key));

    std::string rbuf(payload.size(), '\0');
    struct iovec riov {
      rbuf.data(), rbuf.size()
    };
    ASSERT_EQ(store.get_object_range("/dir/seeded.bin", &riov, 1, 0),
              static_cast<ssize_t>(payload.size()));
    EXPECT_EQ(rbuf, payload);
    EXPECT_EQ(download_calls, 0);
  }
}

TEST(CloudDriveMockServerTest, DaemonUdsLineProtocolStatsEmptyParamNoCrash) {
  INIT_PHOTON();
  MockCloudHttpServer server(Provider::kGoogleDrive);
  uint16_t port = server.start();
  ASSERT_NE(port, 0);

  TempDirGuard staging("cd_uds_stats_empty");
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
  cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port) + "/drive/v3";
  cfg.upload_base_url =
      "http://127.0.0.1:" + std::to_string(port) + "/upload/drive/v3";
  cfg.tls_verify = false;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  ObjStoreOptions store_opts;
  store_opts.request_timeout_us = 10ULL * 1000 * 1000;
  store_opts.cloud_drive_shared =
      make_cloud_drive_shared(cfg, "", staging.path());

  auto mounted = std::make_unique<MountedCloudFs>();
  mounted->bg_env = std::make_unique<BGVCpuObjStoreEnv>();
  auto *executor = new photon::Executor(OSSFS_EVENT_ENGINE,
                                        photon::INIT_IO_NONE, {},
                                        EXECUTOR_QUEUE_OPTION);
  IObjStore *store = executor->perform(
      [&]() { return new_obj_store("", "", store_opts); });
  mounted->executor = executor;
  mounted->store = static_cast<CloudDriveStore *>(store);
  mounted->bg_env->add_obj_store_env(executor, store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.temp_dir = staging.path();
  fs_opts.temp_dir_free_bytes = 64ULL * 1024 * 1024;
  fs_opts.attr_timeout = 1;
  fs_opts.enable_admin_server = true;
  fs_opts.prefetch_concurrency = 0;

  BackgroundVCpuEnv bg{};
  bg.bg_obj_store_env = mounted->bg_env.get();
  mounted->fs = std::make_unique<OssFs>(fs_opts, bg);
  ASSERT_EQ(mounted->fs->init(), 0);

  std::string uds_path = Admin::generate_uds_path_from_pid(::getpid());
  if (::geteuid() != 0 && ::access(uds_path.c_str(), F_OK) != 0) {
    GTEST_SKIP() << "Daemon UDS dir /run/ossfs2 is not writable for non-root UID "
                 << ::geteuid();
  }
  ASSERT_EQ(::access(uds_path.c_str(), F_OK), 0);

  auto send_line = [&](const std::string &line, bool *ok_out) -> std::string {
    if (ok_out) *ok_out = false;
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return {};
    DEFER(::close(fd));
    struct timeval tv {
      5, 0
    };
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, uds_path.c_str(), sizeof(addr.sun_path) - 1);
    if (::connect(fd, reinterpret_cast<struct sockaddr *>(&addr),
                  sizeof(addr)) != 0) {
      return {};
    }
    size_t sent = 0;
    while (sent < line.size()) {
      ssize_t wn = ::write(fd, line.data() + sent, line.size() - sent);
      if (wn < 0 && errno == EINTR) continue;
      if (wn <= 0) return {};
      sent += static_cast<size_t>(wn);
    }
    ::shutdown(fd, SHUT_WR);
    std::string out;
    char buf[1024];
    while (true) {
      ssize_t rn = ::read(fd, buf, sizeof(buf));
      if (rn < 0 && errno == EINTR) continue;
      if (rn < 0) return {};
      if (rn == 0) break;
      out.append(buf, static_cast<size_t>(rn));
    }
    if (ok_out) *ok_out = true;
    return out;
  };

  // Exact repro of daemon UDS line protocol crash: "stats\n" passes default-
  // constructed std::string_view{} (data() == nullptr) as param!
  bool ok = false;
  (void)send_line("stats\n", &ok);
  EXPECT_TRUE(ok);

  // Negative and valid numeric intervals over line protocol must also succeed.
  (void)send_line("stats -5\n", &ok);
  EXPECT_TRUE(ok);
  (void)send_line("stats 5\n", &ok);
  EXPECT_TRUE(ok);

  // Daemon UDS server must still be alive and responsive.
  std::string help_resp = send_line("help\n", &ok);
  EXPECT_TRUE(ok);
  EXPECT_NE(help_resp.find("\"stats\""), std::string::npos);
}

}  // namespace
}  // namespace clouddrive
}  // namespace OssFileSystem

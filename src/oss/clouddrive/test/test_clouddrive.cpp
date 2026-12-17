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

#include <arpa/inet.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <photon/common/executor/executor.h>
#include <photon/net/http/server.h>
#include <photon/net/security-context/tls-stream.h>
#include <photon/net/socket.h>
#include <photon/photon.h>
#include <photon/thread/thread11.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "common/fuse.h"
#include "common/macros.h"
#include "fs/file.h"
#include "fs/fs.h"
#include "metric/metrics_server.h"
#include "fs/random_write_context.h"
#include "metric/metrics.h"
#include "oss/clouddrive/cd_admin.h"
#include "oss/clouddrive/cd_api.h"
#include "oss/clouddrive/cd_authorize.h"
#include "oss/clouddrive/cd_http.h"
#include "oss/clouddrive/cd_id_cache.h"
#include "oss/clouddrive/cd_journal.h"
#include "oss/clouddrive/cd_socketio.h"
#include "oss/clouddrive/cd_json.h"
#include "oss/clouddrive/cd_oauth.h"
#include "oss/clouddrive/cd_read_cache.h"
#include "oss/clouddrive/cd_store.h"
#include "oss/clouddrive/cd_util.h"

namespace OssFileSystem {
namespace clouddrive {
namespace {

class TempDirGuard {
 public:
  explicit TempDirGuard(const std::string &prefix) {
    std::string tmpl = "/tmp/" + prefix + "_XXXXXX";
    char *p = ::mkdtemp(tmpl.data());
    EXPECT_NE(p, nullptr);
    if (p) path_ = p;
  }
  ~TempDirGuard() {
    if (!path_.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(path_, ec);
    }
  }
  const std::string &path() const {
    return path_;
  }

 private:
  std::string path_;
};

std::string read_upload_source(UploadSource *src, uint64_t offset,
                               uint64_t size) {
  std::string out(size, '\0');
  if (size > 0) {
    EXPECT_EQ(src->pread(&out[0], size, offset), static_cast<ssize_t>(size));
  }
  return out;
}

class FakeHttpTransport : public IHttpTransport {
 public:
  struct RecordedRequest {
    HttpMethod method;
    std::string url;
    std::vector<HttpHeader> headers;
    std::string body;
    bool accept_gzip = false;
    uint64_t timeout_us = 0;
  };

  using Handler = std::function<int(const RecordedRequest &, HttpResponse &)>;

  explicit FakeHttpTransport(Handler h) : handler_(std::move(h)) {}

  int send(HttpRequest &req, HttpResponse &resp) override {
    resp.clear();
    RecordedRequest rec;
    rec.method = req.method;
    rec.url = req.url;
    rec.headers = req.headers;
    rec.accept_gzip = req.accept_gzip;
    rec.timeout_us = req.timeout_us;
    if (!req.body.empty()) {
      rec.body = req.body;
    } else if (req.body_source && req.body_size > 0) {
      rec.body = read_upload_source(req.body_source, req.body_offset,
                                    req.body_size);
    }
    {
      std::lock_guard<std::mutex> lk(mu_);
      requests.push_back(rec);
    }

    int r = handler_(rec, resp);
    if (r < 0) return r;
    if (req.sink && resp.ok() && !resp.body.empty()) {
      req.sink->reset();
      ssize_t w = req.sink->write(resp.body.data(), resp.body.size());
      if (w < 0) return static_cast<int>(w);
      resp.sink_bytes = static_cast<uint64_t>(w);
      resp.body.clear();
    }
    return 0;
  }

  std::vector<RecordedRequest> requests;

 private:
  std::mutex mu_;
  Handler handler_;
};

std::string header_value(const std::vector<HttpHeader> &headers,
                         std::string_view name) {
  for (const auto &h : headers) {
    if (h.name.size() == name.size() &&
        strncasecmp(h.name.data(), name.data(), name.size()) == 0) {
      return h.value;
    }
  }
  return {};
}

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
  EXPECT_EQ(parse_provider("s3"), Provider::kUnknown);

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

struct MockCloudNode {
  std::string id;
  std::string name;
  std::string parent_id;
  bool is_dir = false;
  bool trashed = false;
  std::string data;
  std::string version = "v1";
  std::string mtime = "2026-01-01T00:00:00Z";
  uint64_t fs_id = 0;
};

class MockCloudHttpServer {
 public:
  explicit MockCloudHttpServer(Provider provider) : provider_(provider) {
    if (provider == Provider::kBaidu) {
      nodes_["/"] = {"/", "/", "", true, false, "", "v0",
                     "2026-01-01T00:00:00Z", 1};
    } else {
      nodes_["root-id"] = {"root-id", "root", "", true, false, "", "v0"};
    }
  }

  ~MockCloudHttpServer() {
    sock_.reset();
    http_.reset();
  }

  uint16_t start() {
    sock_.reset(photon::net::new_tcp_socket_server());
    http_.reset(photon::net::http::new_http_server());
    sock_->timeout(10UL * 1000 * 1000);
    if (sock_->bind_v4localhost(0) < 0 || sock_->listen() < 0) return 0;
    http_->add_handler({this, &MockCloudHttpServer::handle});
    sock_->set_handler(http_->get_connection_handler());
    sock_->start_loop();
    port_ = sock_->getsockname().port;
    return port_;
  }

  void add_node(MockCloudNode n) {
    std::lock_guard<std::mutex> l(mu_);
    nodes_[n.id] = std::move(n);
  }

  void set_fail_uploads(int count) {
    fail_uploads_remaining_.store(count);
  }

  void set_fail_chunk_puts_after(int pass_chunks, int fail_count) {
    std::lock_guard<std::mutex> l(mu_);
    chunk_puts_to_pass_ = pass_chunks;
    chunk_puts_to_fail_ = fail_count;
  }

  void clear_upload_stats() {
    std::lock_guard<std::mutex> l(mu_);
    chunk_put_offsets_.clear();
    session_creates_ = 0;
    session_cancels_ = 0;
  }

  void clear_sessions() {
    std::lock_guard<std::mutex> l(mu_);
    sessions_.clear();
  }

  std::vector<uint64_t> chunk_put_offsets() {
    std::lock_guard<std::mutex> l(mu_);
    return chunk_put_offsets_;
  }

  int session_creates() {
    std::lock_guard<std::mutex> l(mu_);
    return session_creates_;
  }

  int session_cancels() {
    std::lock_guard<std::mutex> l(mu_);
    return session_cancels_;
  }

  void clear_recorded_ranges() {
    std::lock_guard<std::mutex> l(mu_);
    recorded_ranges_.clear();
  }

  std::vector<std::pair<uint64_t, uint64_t>> recorded_ranges() {
    std::lock_guard<std::mutex> l(mu_);
    return recorded_ranges_;
  }

  std::string get_single_node_data_named(const std::string &parent_id,
                                         const std::string &name) {
    std::lock_guard<std::mutex> l(mu_);
    for (const auto &kv : nodes_) {
      if (!kv.second.trashed && kv.second.parent_id == parent_id &&
          kv.second.name == name) {
        return kv.second.data;
      }
    }
    return {};
  }

  int count_nodes_named(const std::string &parent_id, const std::string &name) {
    std::lock_guard<std::mutex> l(mu_);
    int cnt = 0;
    for (const auto &kv : nodes_) {
      if (!kv.second.trashed && kv.second.parent_id == parent_id &&
          kv.second.name == name) {
        cnt++;
      }
    }
    return cnt;
  }

  std::string get_node_data(const std::string &id) {
    std::lock_guard<std::mutex> l(mu_);
    auto it = nodes_.find(id);
    return it == nodes_.end() ? std::string() : it->second.data;
  }

  void update_node_content(const std::string &id, std::string data,
                           std::string version) {
    std::lock_guard<std::mutex> l(mu_);
    auto it = nodes_.find(id);
    if (it != nodes_.end()) {
      it->second.data = std::move(data);
      it->second.version = std::move(version);
    }
  }

  void move_node(const std::string &id, const std::string &new_parent_id,
                 const std::string &new_name) {
    std::lock_guard<std::mutex> l(mu_);
    auto it = nodes_.find(id);
    if (it != nodes_.end()) {
      it->second.parent_id = new_parent_id;
      it->second.name = new_name;
    }
  }

  int copy_calls() {
    std::lock_guard<std::mutex> l(mu_);
    return copy_calls_;
  }
  int filemetas_calls() {
    std::lock_guard<std::mutex> l(mu_);
    return filemetas_calls_;
  }
  int locateupload_calls() {
    std::lock_guard<std::mutex> l(mu_);
    return locateupload_calls_;
  }
  void set_rotate_token_every(int every_n_requests) {
    std::lock_guard<std::mutex> l(mu_);
    rotate_token_every_ = every_n_requests;
    active_token_ = "mock-at-0";
    token_gen_ = 0;
    authed_req_count_ = 0;
    token_refresh_count_ = 0;
  }
  int token_refresh_count() {
    std::lock_guard<std::mutex> l(mu_);
    return token_refresh_count_;
  }

 private:
  struct UploadSession {
    std::string parent_id;
    std::string existing_id;
    std::string name;
    std::string buf;
    uint64_t expected_total = 0;
    std::map<uint64_t, std::string> parts;
  };

  static std::string url_decode(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
      if (s[i] == '%' && i + 2 < s.size()) {
        auto hex = [](char c) -> int {
          if (c >= '0' && c <= '9') return c - '0';
          if (c >= 'a' && c <= 'f') return c - 'a' + 10;
          if (c >= 'A' && c <= 'F') return c - 'A' + 10;
          return -1;
        };
        int h = hex(s[i + 1]), l = hex(s[i + 2]);
        if (h >= 0 && l >= 0) {
          out += static_cast<char>((h << 4) | l);
          i += 2;
          continue;
        }
      } else if (s[i] == '+') {
        out += ' ';
        continue;
      }
      out += s[i];
    }
    return out;
  }

  static std::string query_param(std::string_view target, std::string_view key) {
    size_t q = target.find('?');
    if (q == std::string_view::npos) return {};
    std::string_view qs = target.substr(q + 1);
    while (!qs.empty()) {
      size_t amp = qs.find('&');
      std::string_view pair = qs.substr(0, amp);
      size_t eq = pair.find('=');
      if (eq != std::string_view::npos && pair.substr(0, eq) == key) {
        return url_decode(pair.substr(eq + 1));
      }
      if (amp == std::string_view::npos) break;
      qs.remove_prefix(amp + 1);
    }
    return {};
  }

  static std::string read_req_body(photon::net::http::Request &req) {
    std::string body;
    char buf[65536];
    while (true) {
      ssize_t n = req.read(buf, sizeof(buf));
      if (n <= 0) break;
      body.append(buf, n);
    }
    return body;
  }

  static int send_json(photon::net::http::Response &resp, int code,
                       const std::string &json) {
    resp.set_result(code);
    resp.headers.insert("Content-Type", "application/json");
    resp.headers.content_length(json.size());
    if (!json.empty()) resp.write(json.data(), json.size());
    return 0;
  }

  static std::string gdrive_item_json(const MockCloudNode &n) {
    std::string mime = n.is_dir ? "application/vnd.google-apps.folder"
                                : "application/octet-stream";
    return "{\"id\":\"" + json_escape(n.id) + "\",\"name\":\"" +
           json_escape(n.name) + "\",\"mimeType\":\"" + mime +
           "\",\"size\":\"" + std::to_string(n.data.size()) +
           "\",\"modifiedTime\":\"" + n.mtime + "\",\"md5Checksum\":\"" +
           json_escape(n.version) + "\",\"parents\":[\"" +
           json_escape(n.parent_id) + "\"],\"trashed\":false}";
  }

  static std::string onedrive_item_json(const MockCloudNode &n) {
    std::string kind = n.is_dir ? "\"folder\":{}" : "\"file\":{}";
    std::string parent =
        n.parent_id.empty()
            ? ""
            : ",\"parentReference\":{\"id\":\"" + json_escape(n.parent_id) +
                  "\"}";
    return "{\"id\":\"" + json_escape(n.id) + "\",\"name\":\"" +
           json_escape(n.name) + "\",\"size\":" +
           std::to_string(n.is_dir ? 0 : n.data.size()) +
           ",\"lastModifiedDateTime\":\"" + n.mtime + "\",\"cTag\":\"" +
           json_escape(n.version) + "\"," + kind + parent + "}";
  }

  std::string next_id() {
    return "item-" + std::to_string(seq_.fetch_add(1));
  }

  int handle_range_download(const MockCloudNode &n,
                            photon::net::http::Request &req,
                            photon::net::http::Response &resp,
                            std::unique_lock<std::mutex> *lk = nullptr) {
    auto rng = req.headers.range();
    uint64_t total = n.data.size();
    if (rng.first >= 0) {
      uint64_t start = static_cast<uint64_t>(rng.first);
      if (start >= total) {
        if (lk && lk->owns_lock()) lk->unlock();
        resp.set_result(416);
        resp.headers.content_length(0);
        return 0;
      }
      uint64_t end = (rng.second >= 0)
                         ? std::min<uint64_t>(rng.second, total - 1)
                         : (total - 1);
      uint64_t len = end - start + 1;
      recorded_ranges_.emplace_back(start, len);
      std::string slice(n.data.data() + start, len);
      if (lk && lk->owns_lock()) lk->unlock();
      resp.set_result(206);
      resp.headers.content_range(start, end, total);
      resp.headers.content_length(len);
      resp.write(slice.data(), slice.size());
      return 0;
    }
    std::string full = n.data;
    if (lk && lk->owns_lock()) lk->unlock();
    resp.set_result(200);
    resp.headers.content_length(total);
    if (total > 0) resp.write(full.data(), full.size());
    return 0;
  }

  int handle(photon::net::http::Request &req,
             photon::net::http::Response &resp, std::string_view) {
    std::string target(req.target());
    std::string path = target.substr(0, target.find('?'));
    std::string body = read_req_body(req);

    if (path == "/token" && req.verb() == photon::net::http::Verb::POST) {
      std::string tok = "mock-at";
      {
        std::lock_guard<std::mutex> l(mu_);
        token_refresh_count_++;
        if (rotate_token_every_ > 0) {
          tok = active_token_;
        }
      }
      return send_json(
          resp, 200,
          "{\"access_token\":\"" + tok + "\",\"expires_in\":3600}");
    }
    if (path == "/mock_slow") {
      int delay_ms = atoi(query_param(target, "ms").c_str());
      if (delay_ms > 0) {
        photon::thread_usleep(static_cast<uint64_t>(delay_ms) * 1000ULL);
      }
      return send_json(resp, 200, R"({"slow_ok":true})");
    }
    if (path == "/mock_echo_auth") {
      std::string auth(req.headers["Authorization"]);
      std::string out = "{\"method\":\"" +
                        std::string(req.verb() == photon::net::http::Verb::GET
                                        ? "GET"
                                        : req.verb() == photon::net::http::Verb::POST
                                              ? "POST"
                                              : req.verb() == photon::net::http::Verb::PUT
                                                    ? "PUT"
                                                    : req.verb() == photon::net::http::Verb::PATCH
                                                          ? "PATCH"
                                                          : "DELETE") +
                        "\",\"auth\":\"" + json_escape(auth) +
                        "\",\"body_len\":" + std::to_string(body.size()) + "}";
      return send_json(resp, 200, out);
    }
    if (path == "/mock_redirect") {
      std::string loc = query_param(target, "to");
      resp.set_result(302);
      resp.headers.insert("Location", loc);
      resp.headers.content_length(0);
      return 0;
    }
    if (path == "/mock_gzip") {
      std::string payload = query_param(target, "repeat") == "big"
                                ? std::string(128 * 1024, 'G')
                                : std::string("{\"gzip_ok\":true,\"msg\":\"hello_curl_h2\"}");
      z_stream zs{};
      deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 16 + MAX_WBITS, 8,
                   Z_DEFAULT_STRATEGY);
      zs.next_in = reinterpret_cast<Bytef *>(payload.data());
      zs.avail_in = static_cast<uInt>(payload.size());
      std::string gz;
      char outbuf[16384];
      int ret = Z_OK;
      do {
        zs.next_out = reinterpret_cast<Bytef *>(outbuf);
        zs.avail_out = sizeof(outbuf);
        ret = deflate(&zs, Z_FINISH);
        gz.append(outbuf, sizeof(outbuf) - zs.avail_out);
      } while (ret == Z_OK);
      deflateEnd(&zs);
      resp.set_result(200);
      resp.headers.insert("Content-Type", "application/json");
      resp.headers.insert("Content-Encoding", "gzip");
      resp.headers.content_length(gz.size());
      resp.write(gz.data(), gz.size());
      return 0;
    }

    {
      std::lock_guard<std::mutex> l(mu_);
      if (rotate_token_every_ > 0) {
        std::string auth(req.headers["Authorization"]);
        if (!auth.empty()) {
          if (auth != "Bearer " + active_token_) {
            return send_json(resp, 401,
                             R"({"error":{"message":"token rotated"}})");
          }
          authed_req_count_++;
          if (authed_req_count_ % rotate_token_every_ == 0) {
            token_gen_++;
            active_token_ = "mock-at-" + std::to_string(token_gen_);
          }
        }
      }
    }

    if (provider_ == Provider::kGoogleDrive) {
      return handle_gdrive(req, resp, target, path, body);
    }
    if (provider_ == Provider::kBaidu) {
      return handle_baidu(req, resp, target, path, body);
    }
    return handle_onedrive(req, resp, target, path, body);
  }

  int handle_gdrive(photon::net::http::Request &req,
                    photon::net::http::Response &resp,
                    const std::string &target, const std::string &path,
                    const std::string &body) {
    using photon::net::http::Verb;
    std::unique_lock<std::mutex> l(mu_);

    if (path == "/upload/drive/v3/files" && req.verb() == Verb::POST) {
      if (consume_upload_failure()) {
        return send_json(resp, 500, R"({"error":{"message":"injected"}})");
      }
      if (query_param(target, "uploadType") == "multipart") {
        std::string ct(req.headers["Content-Type"]);
        size_t bpos = ct.find("boundary=");
        if (bpos == std::string::npos) {
          return send_json(resp, 400, R"({"error":{"message":"no boundary"}})");
        }
        std::string boundary = ct.substr(bpos + 9);
        std::string delim = "--" + boundary;
        size_t p1 = body.find(delim);
        size_t p1_hdr_end = (p1 != std::string::npos)
                                ? body.find("\r\n\r\n", p1)
                                : std::string::npos;
        size_t p2 = (p1_hdr_end != std::string::npos)
                        ? body.find("\r\n" + delim, p1_hdr_end + 4)
                        : std::string::npos;
        size_t p2_hdr_end = (p2 != std::string::npos)
                                ? body.find("\r\n\r\n", p2 + 2)
                                : std::string::npos;
        size_t p_end = (p2_hdr_end != std::string::npos)
                           ? body.rfind("\r\n" + delim + "--")
                           : std::string::npos;
        if (p1_hdr_end == std::string::npos || p2 == std::string::npos ||
            p2_hdr_end == std::string::npos || p_end == std::string::npos ||
            p_end < p2_hdr_end + 4) {
          return send_json(resp, 400,
                           R"({"error":{"message":"bad multipart"}})");
        }
        std::string meta_json =
            body.substr(p1_hdr_end + 4, p2 - (p1_hdr_end + 4));
        std::string payload =
            body.substr(p2_hdr_end + 4, p_end - (p2_hdr_end + 4));
        auto doc = parse_json(meta_json);
        std::string id = next_id();
        MockCloudNode &node = nodes_[id];
        node.id = id;
        node.name = json_str(doc["name"]);
        auto parents = doc["parents"];
        node.parent_id = parents ? json_str(parents[(size_t)0]) : "root-id";
        node.is_dir = false;
        node.trashed = false;
        node.data = std::move(payload);
        node.version = "v-" + std::to_string(seq_.fetch_add(1));
        return send_json(resp, 200, gdrive_item_json(node));
      }
      auto doc = parse_json(body);
      UploadSession s;
      s.name = json_str(doc["name"]);
      auto parents = doc["parents"];
      s.parent_id = parents ? json_str(parents[(size_t)0]) : "root-id";
      std::string sid = "gsess-" + std::to_string(seq_.fetch_add(1));
      sessions_[sid] = std::move(s);
      session_creates_++;
      resp.set_result(200);
      resp.headers.insert("Location",
                          "http://127.0.0.1:" + std::to_string(port_) +
                              "/upload/session/" + sid);
      resp.headers.content_length(0);
      return 0;
    }

    if (path.rfind("/upload/drive/v3/files/", 0) == 0 &&
        req.verb() == Verb::PATCH) {
      if (consume_upload_failure()) {
        return send_json(resp, 500, R"({"error":{"message":"injected"}})");
      }
      std::string id =
          url_decode(path.substr(strlen("/upload/drive/v3/files/")));
      if (!nodes_.count(id) || nodes_[id].trashed) {
        return send_json(resp, 404, R"({"error":{"message":"not found"}})");
      }
      if (query_param(target, "uploadType") == "media") {
        MockCloudNode &node = nodes_[id];
        node.data = body;
        node.version = "v-" + std::to_string(seq_.fetch_add(1));
        return send_json(resp, 200, gdrive_item_json(node));
      }
      UploadSession s;
      s.existing_id = id;
      std::string sid = "gsess-" + std::to_string(seq_.fetch_add(1));
      sessions_[sid] = std::move(s);
      session_creates_++;
      resp.set_result(200);
      resp.headers.insert("Location",
                          "http://127.0.0.1:" + std::to_string(port_) +
                              "/upload/session/" + sid);
      resp.headers.content_length(0);
      return 0;
    }

    if (path.rfind("/upload/session/", 0) == 0 && req.verb() == Verb::DELETE) {
      std::string sid = path.substr(strlen("/upload/session/"));
      sessions_.erase(sid);
      session_cancels_++;
      resp.set_result(204);
      resp.headers.content_length(0);
      return 0;
    }

    if (path.rfind("/upload/session/", 0) == 0 && req.verb() == Verb::PUT) {
      std::string sid = path.substr(strlen("/upload/session/"));
      auto sit = sessions_.find(sid);
      if (sit == sessions_.end()) {
        return send_json(resp, 404, R"({"error":{"message":"no session"}})");
      }
      std::string cr(req.headers["Content-Range"]);
      UploadSession &s = sit->second;
      bool is_probe = (cr.rfind("bytes */", 0) == 0 && cr != "bytes */0" &&
                       body.empty());
      if (!is_probe) {
        if (!body.empty() && consume_chunk_put_failure_locked()) {
          return send_json(resp, 500,
                           R"({"error":{"message":"injected chunk"}})");
        }
        uint64_t start = s.buf.size();
        if (cr.rfind("bytes ", 0) == 0 && cr.find("*/") == std::string::npos) {
          size_t dash = cr.find('-', 6);
          if (dash != std::string::npos) {
            start = std::stoull(cr.substr(6, dash - 6));
          }
        }
        if (!body.empty()) {
          chunk_put_offsets_.push_back(start);
          if (start <= s.buf.size()) {
            if (start + body.size() > s.buf.size()) {
              s.buf.resize(start);
              s.buf.append(body);
            }
          } else {
            s.buf.append(body);
          }
        }
        size_t slash = cr.rfind('/');
        bool unknown_total =
            (slash != std::string::npos && cr.substr(slash + 1) == "*");
        uint64_t total =
            (!unknown_total && slash != std::string::npos)
                ? std::stoull(cr.substr(slash + 1))
                : s.buf.size();
        if (unknown_total || s.buf.size() < total) {
          resp.set_result(308);
          if (!s.buf.empty()) {
            resp.headers.insert("Range",
                                "bytes=0-" + std::to_string(s.buf.size() - 1));
          }
          resp.headers.content_length(0);
          return 0;
        }
        std::string id = s.existing_id.empty() ? next_id() : s.existing_id;
        MockCloudNode &node = nodes_[id];
        if (s.existing_id.empty()) {
          node.id = id;
          node.name = s.name;
          node.parent_id = s.parent_id;
          node.is_dir = false;
        }
        node.trashed = false;
        node.data = std::move(s.buf);
        node.version = "v-" + std::to_string(seq_.fetch_add(1));
        std::string out = gdrive_item_json(node);
        sessions_.erase(sit);
        return send_json(resp, 200, out);
      }
      resp.set_result(308);
      if (!s.buf.empty()) {
        resp.headers.insert("Range",
                            "bytes=0-" + std::to_string(s.buf.size() - 1));
      }
      resp.headers.content_length(0);
      return 0;
    }

    if (path == "/drive/v3/about" && req.verb() == Verb::GET) {
      return send_json(
          resp, 200,
          R"({"storageQuota":{"limit":"16106127360","usage":"4294967296"}})");
    }

    if (path == "/drive/v3/files" && req.verb() == Verb::GET) {
      std::string q = query_param(target, "q");
      // Parse "'<parent>' in parents" and optional "name = '<name>'".
      std::string parent_id, match_name;
      size_t inp = q.find(" in parents");
      if (inp != std::string::npos && inp >= 2) {
        size_t qstart = q.rfind('\'', inp - 2);
        if (qstart != std::string::npos) {
          parent_id = q.substr(qstart + 1, inp - 2 - qstart);
        }
      }
      size_t neq = q.find("name = '");
      if (neq != std::string::npos) {
        size_t pos = neq + 8;
        while (pos < q.size()) {
          if (q[pos] == '\\' && pos + 1 < q.size()) {
            match_name += q[++pos];
          } else if (q[pos] == '\'') {
            break;
          } else {
            match_name += q[pos];
          }
          pos++;
        }
      }

      std::string arr = "{\"files\":[";
      bool first = true;
      for (const auto &kv : nodes_) {
        const auto &n = kv.second;
        if (n.trashed || n.parent_id != parent_id) continue;
        if (!match_name.empty() && n.name != match_name) continue;
        if (!first) arr += ',';
        first = false;
        arr += gdrive_item_json(n);
      }
      arr += "]}";
      return send_json(resp, 200, arr);
    }

    if (path == "/drive/v3/files" && req.verb() == Verb::POST) {
      auto doc = parse_json(body);
      std::string id = next_id();
      MockCloudNode n;
      n.id = id;
      n.name = json_str(doc["name"]);
      auto parents = doc["parents"];
      n.parent_id = parents ? json_str(parents[(size_t)0]) : "root-id";
      n.is_dir =
          json_str(doc["mimeType"]) == "application/vnd.google-apps.folder";
      nodes_[id] = n;
      return send_json(resp, 200, gdrive_item_json(n));
    }

    if (path.rfind("/drive/v3/files/", 0) == 0) {
      std::string rest = path.substr(strlen("/drive/v3/files/"));
      size_t slash = rest.find('/');
      std::string id =
          url_decode(slash == std::string::npos ? rest : rest.substr(0, slash));
      std::string action =
          slash == std::string::npos ? "" : rest.substr(slash);
      if (id == "root") id = "root-id";
      auto it = nodes_.find(id);
      if (it == nodes_.end() || it->second.trashed) {
        return send_json(resp, 404, R"({"error":{"message":"not found"}})");
      }
      if (action == "/copy" && req.verb() == Verb::POST) {
        auto doc = parse_json(body);
        std::string new_id = next_id();
        MockCloudNode c = it->second;
        c.id = new_id;
        std::string nm = json_str(doc["name"]);
        if (!nm.empty()) c.name = nm;
        auto parents = doc["parents"];
        if (parents && parents.num_children() > 0) {
          c.parent_id = json_str(parents[(size_t)0]);
        }
        c.version = "v-" + std::to_string(seq_.fetch_add(1));
        nodes_[new_id] = c;
        copy_calls_++;
        return send_json(resp, 200, gdrive_item_json(c));
      }
      if (!action.empty()) {
        return send_json(resp, 404, R"({"error":{"message":"unknown"}})");
      }
      if (req.verb() == Verb::GET) {
        if (query_param(target, "alt") == "media") {
          return handle_range_download(it->second, req, resp, &l);
        }
        return send_json(resp, 200, gdrive_item_json(it->second));
      }
      if (req.verb() == Verb::PATCH) {
        auto doc = parse_json(body);
        if (doc["trashed"] && json_bool(doc["trashed"])) {
          it->second.trashed = true;
          return send_json(resp, 200, "{\"id\":\"" + id + "\"}");
        }
        std::string new_name = json_str(doc["name"]);
        if (!new_name.empty()) it->second.name = new_name;
        std::string new_mtime = json_str(doc["modifiedTime"]);
        if (!new_mtime.empty()) it->second.mtime = new_mtime;
        std::string add_p = query_param(target, "addParents");
        if (!add_p.empty()) it->second.parent_id = add_p;
        return send_json(resp, 200, gdrive_item_json(it->second));
      }
      if (req.verb() == Verb::DELETE) {
        nodes_.erase(it);
        resp.set_result(204);
        resp.headers.content_length(0);
        return 0;
      }
    }
    return send_json(resp, 404, R"({"error":{"message":"unknown"}})");
  }

  MockCloudNode *find_child_onedrive(const std::string &parent_id,
                                     std::string_view name) {
    for (auto &kv : nodes_) {
      if (!kv.second.trashed && kv.second.parent_id == parent_id &&
          strcasecmp(kv.second.name.c_str(), std::string(name).c_str()) == 0) {
        return &kv.second;
      }
    }
    return nullptr;
  }

  int handle_onedrive(photon::net::http::Request &req,
                      photon::net::http::Response &resp,
                      const std::string &target, const std::string &path,
                      const std::string &body) {
    using photon::net::http::Verb;
    std::unique_lock<std::mutex> l(mu_);

    if (path == "/v1.0/me/drive") {
      return send_json(resp, 200, R"({"id":"od-drive"})");
    }
    if (path == "/v1.0/drives/od-drive" && req.verb() == Verb::GET) {
      return send_json(
          resp, 200,
          R"({"id":"od-drive","quota":{"total":1099511627776,"used":10737418240,"remaining":1088774209536}})");
    }
    if (path.rfind("/od-monitor/", 0) == 0 && req.verb() == Verb::GET) {
      if (!req.headers["Authorization"].empty()) {
        return send_json(resp, 400, R"({"error":{"code":"authLeaked"}})");
      }
      std::string res_id = path.substr(strlen("/od-monitor/"));
      return send_json(resp, 200,
                       "{\"status\":\"completed\",\"resourceId\":\"" +
                           json_escape(res_id) + "\"}");
    }
    if (path == "/v1.0/drives/od-drive/root") {
      return send_json(resp, 200, onedrive_item_json(nodes_["root-id"]));
    }

    if (path.rfind("/od-cdn/", 0) == 0 && req.verb() == Verb::GET) {
      std::string id = path.substr(strlen("/od-cdn/"));
      auto it = nodes_.find(id);
      if (it == nodes_.end()) return send_json(resp, 404, "{}");
      return handle_range_download(it->second, req, resp, &l);
    }

    if (path.rfind("/od-upload/", 0) == 0) {
      std::string sid = path.substr(strlen("/od-upload/"));
      auto sit = sessions_.find(sid);
      if (sit == sessions_.end()) return send_json(resp, 404, "{}");
      if (req.verb() == Verb::GET) {
        return send_json(
            resp, 200,
            "{\"nextExpectedRanges\":[\"" +
                std::to_string(sit->second.buf.size()) + "-\"]}");
      }
      if (req.verb() == Verb::DELETE) {
        session_cancels_++;
        sessions_.erase(sit);
        resp.set_result(204);
        resp.headers.content_length(0);
        return 0;
      }
      if (req.verb() == Verb::PUT) {
        if (consume_chunk_put_failure_locked()) {
          return send_json(resp, 500,
                           R"({"error":{"code":"generalException"}})");
        }
        std::string cr(req.headers["Content-Range"]);
        size_t slash = cr.rfind('/');
        uint64_t total = std::stoull(cr.substr(slash + 1));
        UploadSession &s = sit->second;
        uint64_t start = s.buf.size();
        if (cr.rfind("bytes ", 0) == 0) {
          size_t dash = cr.find('-', 6);
          if (dash != std::string::npos) {
            start = std::stoull(cr.substr(6, dash - 6));
          }
        }
        chunk_put_offsets_.push_back(start);
        if (start <= s.buf.size()) {
          if (start + body.size() > s.buf.size()) {
            s.buf.resize(start);
            s.buf.append(body);
          }
        } else {
          s.buf.append(body);
        }
        if (s.buf.size() < total) {
          return send_json(
              resp, 202,
              "{\"nextExpectedRanges\":[\"" + std::to_string(s.buf.size()) +
                  "-\"]}");
        }
        std::string id = s.existing_id.empty() ? next_id() : s.existing_id;
        MockCloudNode &node = nodes_[id];
        if (s.existing_id.empty()) {
          node.id = id;
          node.name = s.name;
          node.parent_id = s.parent_id;
          node.is_dir = false;
        }
        node.data = std::move(s.buf);
        node.version = "v-" + std::to_string(seq_.fetch_add(1));
        std::string out = onedrive_item_json(node);
        sessions_.erase(sit);
        return send_json(resp, 200, out);
      }
    }

    constexpr const char kItemsPrefix[] = "/v1.0/drives/od-drive/items/";
    if (path.rfind(kItemsPrefix, 0) != 0) {
      return send_json(resp, 404, R"({"error":{"code":"itemNotFound"}})");
    }
    std::string rest = path.substr(strlen(kItemsPrefix));

    // /items/{parent}:/{name}:[/content|/createUploadSession]
    size_t colon = rest.find(":/");
    if (colon != std::string::npos) {
      std::string parent_id = url_decode(rest.substr(0, colon));
      size_t end_colon = rest.find(':', colon + 2);
      if (end_colon == std::string::npos) {
        return send_json(resp, 400, "{}");
      }
      std::string name =
          url_decode(rest.substr(colon + 2, end_colon - (colon + 2)));
      std::string suffix = rest.substr(end_colon + 1);

      if (suffix == "/content" && req.verb() == Verb::PUT) {
        if (consume_upload_failure()) {
          return send_json(resp, 500, R"({"error":{"code":"generalException"}})");
        }
        MockCloudNode *existing = find_child_onedrive(parent_id, name);
        std::string id = existing ? existing->id : next_id();
        MockCloudNode &node = nodes_[id];
        node.id = id;
        node.name = name;
        node.parent_id = parent_id;
        node.is_dir = false;
        node.data = body;
        node.version = "v-" + std::to_string(seq_.fetch_add(1));
        return send_json(resp, existing ? 200 : 201, onedrive_item_json(node));
      }
      if (suffix == "/createUploadSession" && req.verb() == Verb::POST) {
        if (consume_upload_failure()) {
          return send_json(resp, 500, R"({"error":{"code":"generalException"}})");
        }
        MockCloudNode *existing = find_child_onedrive(parent_id, name);
        UploadSession s;
        s.parent_id = parent_id;
        s.name = name;
        if (existing) s.existing_id = existing->id;
        std::string sid = "osess-" + std::to_string(seq_.fetch_add(1));
        sessions_[sid] = std::move(s);
        session_creates_++;
        return send_json(resp, 200,
                         "{\"uploadUrl\":\"http://127.0.0.1:" +
                             std::to_string(port_) + "/od-upload/" + sid +
                             "\"}");
      }
      if (suffix.empty() && req.verb() == Verb::GET) {
        MockCloudNode *c = find_child_onedrive(parent_id, name);
        if (!c) {
          return send_json(resp, 404, R"({"error":{"code":"itemNotFound"}})");
        }
        return send_json(resp, 200, onedrive_item_json(*c));
      }
    }

    size_t slash = rest.find('/');
    std::string id =
        url_decode(slash == std::string::npos ? rest : rest.substr(0, slash));
    std::string action =
        (slash == std::string::npos) ? "" : rest.substr(slash);
    auto it = nodes_.find(id);
    if (it == nodes_.end() || it->second.trashed) {
      return send_json(resp, 404, R"({"error":{"code":"itemNotFound"}})");
    }

    if (action.empty()) {
      if (req.verb() == Verb::GET) {
        std::string inm(req.headers["If-None-Match"]);
        if (!inm.empty() && inm == "\"et-" + it->second.version + "\"") {
          resp.set_result(304);
          resp.headers.content_length(0);
          return 0;
        }
        return send_json(resp, 200, onedrive_item_json(it->second));
      }
      if (req.verb() == Verb::PATCH) {
        auto doc = parse_json(body);
        std::string new_name = json_str(doc["name"]);
        std::string new_parent = json_str(doc["parentReference"]["id"]);
        if (new_parent.empty()) new_parent = it->second.parent_id;
        MockCloudNode *conflict =
            find_child_onedrive(new_parent, new_name.empty() ? it->second.name
                                                             : new_name);
        if (conflict && conflict->id != id) {
          return send_json(resp, 409,
                           R"({"error":{"code":"nameAlreadyExists"}})");
        }
        if (!new_name.empty()) it->second.name = new_name;
        it->second.parent_id = new_parent;
        std::string new_mtime =
            json_str(doc["fileSystemInfo"]["lastModifiedDateTime"]);
        if (!new_mtime.empty()) it->second.mtime = new_mtime;
        return send_json(resp, 200, onedrive_item_json(it->second));
      }
      if (req.verb() == Verb::DELETE) {
        nodes_.erase(it);
        resp.set_result(204);
        resp.headers.content_length(0);
        return 0;
      }
    }

    if (action == "/children" && req.verb() == Verb::GET) {
      std::vector<MockCloudNode> children;
      for (const auto &kv : nodes_) {
        if (!kv.second.trashed && kv.second.parent_id == id) {
          children.push_back(kv.second);
        }
      }
      std::sort(children.begin(), children.end(),
                [](const MockCloudNode &a, const MockCloudNode &b) {
                  return a.id < b.id;
                });
      std::string skip_s = query_param(target, "$skiptoken");
      size_t skip = skip_s.empty() ? 0 : std::stoull(skip_s);
      // Force pagination across pages in tests (2 items per page unless top=1).
      size_t page_sz = query_param(target, "$top") == "1" ? 1 : 2;
      size_t end = std::min(children.size(), skip + page_sz);
      std::string out = "{\"value\":[";
      for (size_t i = skip; i < end; i++) {
        if (i > skip) out += ',';
        out += onedrive_item_json(children[i]);
      }
      out += "]";
      if (end < children.size() && page_sz > 1) {
        out += ",\"@odata.nextLink\":\"http://127.0.0.1:" +
               std::to_string(port_) + "/v1.0/drives/od-drive/items/" + id +
               "/children?$skiptoken=" + std::to_string(end) + "\"";
      }
      out += "}";
      return send_json(resp, 200, out);
    }

    if (action == "/children" && req.verb() == Verb::POST) {
      auto doc = parse_json(body);
      std::string name = json_str(doc["name"]);
      if (find_child_onedrive(id, name)) {
        return send_json(resp, 409,
                         R"({"error":{"code":"nameAlreadyExists"}})");
      }
      std::string cid = next_id();
      MockCloudNode c{cid, name, id, true, false, "", "v1"};
      nodes_[cid] = c;
      return send_json(resp, 201, onedrive_item_json(c));
    }

    if (action == "/content" && req.verb() == Verb::GET) {
      resp.set_result(302);
      resp.headers.insert("Location",
                          "http://127.0.0.1:" + std::to_string(port_) +
                              "/od-cdn/" + id);
      resp.headers.content_length(0);
      return 0;
    }

    if (action == "/content" && req.verb() == Verb::PUT) {
      if (consume_upload_failure()) {
        return send_json(resp, 500, R"({"error":{"code":"generalException"}})");
      }
      std::string if_match(req.headers["If-Match"]);
      if (!if_match.empty() && if_match != it->second.version) {
        return send_json(
            resp, 412,
            R"({"error":{"code":"preconditionFailed","message":"etag mismatch"}})");
      }
      it->second.data = body;
      it->second.version = "v-" + std::to_string(seq_.fetch_add(1));
      return send_json(resp, 200, onedrive_item_json(it->second));
    }

    if (action == "/copy" && req.verb() == Verb::POST) {
      auto doc = parse_json(body);
      std::string dst_name = json_str(doc["name"], it->second.name);
      std::string dst_parent =
          json_str(doc["parentReference"]["id"], it->second.parent_id);
      std::string new_id = next_id();
      MockCloudNode c = it->second;
      c.id = new_id;
      c.name = dst_name;
      c.parent_id = dst_parent;
      c.version = "v-" + std::to_string(seq_.fetch_add(1));
      nodes_[new_id] = c;
      copy_calls_++;
      resp.set_result(202);
      resp.headers.insert("Location",
                          "http://127.0.0.1:" + std::to_string(port_) +
                              "/od-monitor/" + new_id);
      resp.headers.content_length(0);
      return 0;
    }

    if (action == "/createUploadSession" && req.verb() == Verb::POST) {
      if (consume_upload_failure()) {
        return send_json(resp, 500, R"({"error":{"code":"generalException"}})");
      }
      std::string if_match(req.headers["If-Match"]);
      if (!if_match.empty() && if_match != it->second.version) {
        return send_json(
            resp, 412,
            R"({"error":{"code":"preconditionFailed","message":"etag mismatch"}})");
      }
      UploadSession s;
      s.existing_id = id;
      std::string sid = "osess-" + std::to_string(seq_.fetch_add(1));
      sessions_[sid] = std::move(s);
      session_creates_++;
      return send_json(resp, 200,
                       "{\"uploadUrl\":\"http://127.0.0.1:" +
                           std::to_string(port_) + "/od-upload/" + sid + "\"}");
    }

    return send_json(resp, 404, R"({"error":{"code":"itemNotFound"}})");
  }

  static std::string form_param(std::string_view form, std::string_view key) {
    while (!form.empty()) {
      size_t amp = form.find('&');
      std::string_view pair = form.substr(0, amp);
      size_t eq = pair.find('=');
      if (eq != std::string_view::npos && pair.substr(0, eq) == key) {
        return url_decode(pair.substr(eq + 1));
      }
      if (amp == std::string_view::npos) break;
      form.remove_prefix(amp + 1);
    }
    return {};
  }

  static std::string compute_md5(std::string_view data) {
    unsigned char d[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_md5(), nullptr);
    EVP_DigestUpdate(ctx, data.data(), data.size());
    EVP_DigestFinal_ex(ctx, d, &n);
    EVP_MD_CTX_free(ctx);
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    for (unsigned int i = 0; i < n; i++) {
      out += kHex[(d[i] >> 4) & 0xf];
      out += kHex[d[i] & 0xf];
    }
    return out;
  }

  static std::string baidu_item_json(const MockCloudNode &n) {
    return "{\"fs_id\":" + std::to_string(n.fs_id) + ",\"path\":\"" +
           json_escape(n.id) + "\",\"server_filename\":\"" +
           json_escape(n.name) + "\",\"isdir\":" + (n.is_dir ? "1" : "0") +
           ",\"size\":" + std::to_string(n.is_dir ? 0 : n.data.size()) +
           ",\"server_mtime\":1767225600,\"md5\":\"" +
           json_escape(n.version) + "\"}";
  }

  MockCloudNode *find_baidu_by_fsid(uint64_t fs_id) {
    for (auto &kv : nodes_) {
      if (!kv.second.trashed && kv.second.fs_id == fs_id) return &kv.second;
    }
    return nullptr;
  }

  int handle_baidu(photon::net::http::Request &req,
                   photon::net::http::Response &resp,
                   const std::string &target, const std::string &path,
                   const std::string &body) {
    using photon::net::http::Verb;
    std::unique_lock<std::mutex> l(mu_);

    if (path.rfind("/bd-cdn/", 0) == 0 && req.verb() == Verb::GET) {
      if (req.headers["User-Agent"] != "pan.baidu.com" ||
          !query_param(target, "access_token").empty()) {
        return send_json(resp, 403, R"({"errno":-7})");
      }
      uint64_t fs_id = std::stoull(path.substr(strlen("/bd-cdn/")));
      MockCloudNode *n = find_baidu_by_fsid(fs_id);
      if (!n) return send_json(resp, 404, R"({"errno":-9})");
      return handle_range_download(*n, req, resp, &l);
    }

    if (path.rfind("/bd-dlink/", 0) == 0 &&
        (req.verb() == Verb::GET || req.verb() == Verb::HEAD)) {
      if (req.headers["User-Agent"] != "pan.baidu.com" ||
          query_param(target, "access_token").empty()) {
        return send_json(resp, 403, R"({"errno":-6})");
      }
      std::string fs_s = path.substr(strlen("/bd-dlink/"));
      resp.set_result(302);
      resp.headers.insert("Location",
                          "http://127.0.0.1:" + std::to_string(port_) +
                              "/bd-cdn/" + fs_s);
      resp.headers.content_length(0);
      return 0;
    }

    if (query_param(target, "access_token").empty()) {
      return send_json(resp, 200, R"({"errno":-6,"errmsg":"missing token"})");
    }

    if (path == "/api/quota" && req.verb() == Verb::GET) {
      return send_json(
          resp, 200,
          R"({"errno":0,"total":5497558138880,"used":53687091200,"free":5443871047680})");
    }

    if (path == "/rest/2.0/xpan/multimedia" &&
        query_param(target, "method") == "filemetas") {
      if (req.headers["User-Agent"] != "pan.baidu.com") {
        return send_json(resp, 403, R"({"errno":-7})");
      }
      filemetas_calls_++;
      auto fdoc = parse_json("{\"a\":" + query_param(target, "fsids") + "}");
      auto farr = fdoc ? fdoc["a"] : JsonNode();
      std::string list_json = "[";
      bool first = true;
      for (size_t i = 0; farr && i < farr.num_children(); i++) {
        uint64_t fs_id = static_cast<uint64_t>(json_int(farr[i], 0));
        MockCloudNode *n = find_baidu_by_fsid(fs_id);
        if (!n) continue;
        if (!first) list_json += ',';
        first = false;
        std::string dlink = "http://127.0.0.1:" + std::to_string(port_) +
                            "/bd-dlink/" + std::to_string(fs_id) + "?fid=" +
                            std::to_string(fs_id);
        list_json += "{\"fs_id\":" + std::to_string(fs_id) + ",\"dlink\":\"" +
                     json_escape(dlink) + "\",\"size\":" +
                     std::to_string(n->data.size()) + "}";
      }
      list_json += "]";
      return send_json(resp, 200, "{\"errno\":0,\"list\":" + list_json + "}");
    }

    if (path == "/rest/2.0/pcs/file" &&
        query_param(target, "method") == "locateupload") {
      locateupload_calls_++;
      return send_json(
          resp, 200,
          "{\"host\":\"127.0.0.1:" + std::to_string(port_) +
              "\",\"servers\":[{\"server\":\"http://127.0.0.1:" +
              std::to_string(port_) + "\"}]}");
    }

    if (path == "/rest/2.0/pcs/superfile2" &&
        query_param(target, "method") == "upload") {
      std::string sid = query_param(target, "uploadid");
      uint64_t partseq = std::stoull(query_param(target, "partseq"));
      auto sit = sessions_.find(sid);
      if (sit == sessions_.end()) {
        return send_json(resp, 404, R"({"error_code":31066})");
      }
      if (consume_chunk_put_failure_locked()) {
        return send_json(resp, 500, R"({"errno":31034})");
      }
      size_t hdr_end = body.find("\r\n\r\n");
      size_t tail = body.rfind("\r\n--");
      if (hdr_end == std::string::npos || tail == std::string::npos ||
          tail < hdr_end + 4) {
        return send_json(resp, 400, R"({"error_code":2})");
      }
      std::string slice = body.substr(hdr_end + 4, tail - (hdr_end + 4));
      chunk_put_offsets_.push_back(partseq);
      sit->second.parts[partseq] = slice;
      return send_json(resp, 200,
                       "{\"md5\":\"" + compute_md5(slice) + "\"}");
    }

    if (path == "/rest/2.0/xpan/file") {
      std::string method = query_param(target, "method");
      if (method == "list") {
        std::string dir = normalize_path(query_param(target, "dir"));
        if (!nodes_.count(dir) || !nodes_[dir].is_dir) {
          return send_json(resp, 200, R"({"errno":-9})");
        }
        std::vector<MockCloudNode> children;
        for (const auto &kv : nodes_) {
          if (!kv.second.trashed && kv.second.parent_id == dir) {
            children.push_back(kv.second);
          }
        }
        std::sort(children.begin(), children.end(),
                  [](const MockCloudNode &a, const MockCloudNode &b) {
                    return a.name < b.name;
                  });
        std::string start_s = query_param(target, "start");
        std::string limit_s = query_param(target, "limit");
        size_t start = start_s.empty() ? 0 : std::stoull(start_s);
        size_t req_limit = limit_s.empty() ? 1000 : std::stoull(limit_s);
        size_t page_sz = std::max<size_t>(1, req_limit);
        size_t end = std::min(children.size(), start + page_sz);
        std::string out = "{\"errno\":0,\"list\":[";
        for (size_t i = start; i < end; i++) {
          if (i > start) out += ',';
          out += baidu_item_json(children[i]);
        }
        out += "]}";
        return send_json(resp, 200, out);
      }

      if (method == "precreate" && req.verb() == Verb::POST) {
        if (consume_upload_failure()) {
          return send_json(resp, 500, R"({"errno":31034})");
        }
        std::string fpath = normalize_path(form_param(body, "path"));
        auto bl_doc =
            parse_json("{\"a\":" + form_param(body, "block_list") + "}");
        auto bl_arr = bl_doc ? bl_doc["a"] : JsonNode();
        size_t num_parts = bl_arr ? bl_arr.num_children() : 0;
        UploadSession s;
        s.existing_id = fpath;
        std::string sid = "bdsess-" + std::to_string(seq_.fetch_add(1));
        sessions_[sid] = std::move(s);
        session_creates_++;
        std::string bl_idx = "[";
        for (size_t i = 0; i < num_parts; i++) {
          if (i > 0) bl_idx += ',';
          bl_idx += std::to_string(i);
        }
        bl_idx += "]";
        return send_json(resp, 200,
                         "{\"errno\":0,\"return_type\":1,\"uploadid\":\"" +
                             sid + "\",\"block_list\":" + bl_idx + "}");
      }

      if (method == "create" && req.verb() == Verb::POST) {
        std::string fpath = normalize_path(form_param(body, "path"));
        std::string isdir = form_param(body, "isdir");
        std::string_view p_sv, n_sv;
        split_path(fpath, &p_sv, &n_sv);
        if (!nodes_.count(std::string(p_sv))) {
          return send_json(resp, 200, R"({"errno":-9})");
        }
        if (isdir == "1") {
          if (nodes_.count(fpath) && !nodes_[fpath].trashed) {
            return send_json(resp, 200, R"({"errno":-8})");
          }
          uint64_t fs_id = 1000 + seq_.fetch_add(1);
          MockCloudNode dir{fpath, std::string(n_sv), std::string(p_sv),
                            true,  false,             "",
                            "",    "2026-01-01T00:00:00Z", fs_id};
          nodes_[fpath] = dir;
          return send_json(resp, 200,
                           "{\"errno\":0,\"fs_id\":" + std::to_string(fs_id) +
                               ",\"path\":\"" + json_escape(fpath) +
                               "\",\"mtime\":1767225600,\"isdir\":1}");
        }

        std::string sid = form_param(body, "uploadid");
        std::string full_data;
        auto sit = sessions_.find(sid);
        if (sit != sessions_.end()) {
          for (const auto &pkv : sit->second.parts) {
            full_data.append(pkv.second);
          }
          sessions_.erase(sit);
        }
        uint64_t fs_id = nodes_.count(fpath) && nodes_[fpath].fs_id > 0
                             ? nodes_[fpath].fs_id
                             : (1000 + seq_.fetch_add(1));
        std::string md5 = compute_md5(full_data);
        MockCloudNode fn{fpath, std::string(n_sv), std::string(p_sv),
                         false, false,             std::move(full_data),
                         md5,   "2026-01-01T00:00:00Z", fs_id};
        nodes_[fpath] = fn;
        return send_json(resp, 200,
                         "{\"errno\":0,\"fs_id\":" + std::to_string(fs_id) +
                             ",\"path\":\"" + json_escape(fpath) +
                             "\",\"size\":" + std::to_string(fn.data.size()) +
                             ",\"mtime\":1767225600,\"isdir\":0,\"md5\":\"" +
                             md5 + "\"}");
      }

      if (method == "filemanager" && req.verb() == Verb::POST) {
        std::string opera = query_param(target, "opera");
        auto fl_wrap =
            parse_json("{\"a\":" + form_param(body, "filelist") + "}");
        auto fl_doc = fl_wrap ? fl_wrap["a"] : JsonNode();
        if (!fl_doc || fl_doc.num_children() == 0) {
          return send_json(resp, 200, R"({"errno":2})");
        }
        if (opera == "delete") {
          std::string target_path = normalize_path(json_str(fl_doc[(size_t)0]));
          if (!nodes_.count(target_path)) {
            return send_json(resp, 200, R"({"errno":-9})");
          }
          std::string prefix = target_path + "/";
          for (auto it = nodes_.begin(); it != nodes_.end();) {
            if (it->first == target_path || it->first.rfind(prefix, 0) == 0) {
              it = nodes_.erase(it);
            } else {
              ++it;
            }
          }
          return send_json(resp, 200, R"({"errno":0,"info":[{"errno":0}]})");
        }
        if (opera == "copy") {
          auto entry = fl_doc[(size_t)0];
          std::string src = normalize_path(json_str(entry["path"]));
          auto sit = nodes_.find(src);
          if (sit == nodes_.end()) {
            return send_json(resp, 200, R"({"errno":-9})");
          }
          std::string_view sp_sv, sn_sv;
          split_path(src, &sp_sv, &sn_sv);
          std::string dest = normalize_path(json_str(entry["dest"], sp_sv));
          std::string newname = json_str(entry["newname"], sn_sv);
          std::string dst = join_path(dest, newname);
          MockCloudNode c = sit->second;
          c.id = dst;
          c.name = newname;
          c.parent_id = dest;
          c.fs_id = 1000 + seq_.fetch_add(1);
          nodes_[dst] = std::move(c);
          copy_calls_++;
          return send_json(resp, 200, R"({"errno":0,"info":[{"errno":0}]})");
        }
        if (opera == "rename" || opera == "move") {
          auto entry = fl_doc[(size_t)0];
          std::string src = normalize_path(json_str(entry["path"]));
          if (!nodes_.count(src)) {
            return send_json(resp, 200, R"({"errno":-9})");
          }
          std::string_view sp_sv, sn_sv;
          split_path(src, &sp_sv, &sn_sv);
          std::string dest =
              (opera == "rename")
                  ? std::string(sp_sv)
                  : normalize_path(json_str(entry["dest"], sp_sv));
          std::string newname = json_str(entry["newname"], sn_sv);
          std::string dst = join_path(dest, newname);
          std::string old_pfx = src + "/";
          std::vector<std::pair<std::string, MockCloudNode>> moved;
          for (auto it = nodes_.begin(); it != nodes_.end();) {
            if (it->first == src || it->first.rfind(old_pfx, 0) == 0) {
              std::string np = dst + it->first.substr(src.size());
              MockCloudNode node = std::move(it->second);
              node.id = np;
              if (np == dst) {
                node.name = newname;
                node.parent_id = dest;
              } else {
                std::string_view np_p, np_n;
                split_path(np, &np_p, &np_n);
                node.parent_id = std::string(np_p);
              }
              moved.emplace_back(np, std::move(node));
              it = nodes_.erase(it);
            } else {
              ++it;
            }
          }
          for (auto &mkv : moved) nodes_[mkv.first] = std::move(mkv.second);
          return send_json(resp, 200, R"({"errno":0,"info":[{"errno":0}]})");
        }
      }
    }

    return send_json(resp, 404, R"({"errno":-9})");
  }

  bool consume_upload_failure() {
    int cur = fail_uploads_remaining_.load();
    while (cur > 0) {
      if (fail_uploads_remaining_.compare_exchange_weak(cur, cur - 1)) {
        return true;
      }
    }
    return false;
  }

  bool consume_chunk_put_failure_locked() {
    if (chunk_puts_to_fail_ <= 0) return false;
    if (chunk_puts_to_pass_ > 0) {
      chunk_puts_to_pass_--;
      return false;
    }
    chunk_puts_to_fail_--;
    return true;
  }

  Provider provider_;
  std::unique_ptr<photon::net::ISocketServer> sock_;
  std::unique_ptr<photon::net::http::HTTPServer> http_;
  uint16_t port_ = 0;
  std::mutex mu_;
  std::map<std::string, MockCloudNode> nodes_;
  std::map<std::string, UploadSession> sessions_;
  std::atomic<uint64_t> seq_{1};
  std::atomic<int> fail_uploads_remaining_{0};
  int chunk_puts_to_pass_ = 0;
  int chunk_puts_to_fail_ = 0;
  std::vector<uint64_t> chunk_put_offsets_;
  int session_creates_ = 0;
  int session_cancels_ = 0;
  int copy_calls_ = 0;
  int filemetas_calls_ = 0;
  int locateupload_calls_ = 0;
  int rotate_token_every_ = 0;
  int token_gen_ = 0;
  int authed_req_count_ = 0;
  int token_refresh_count_ = 0;
  std::string active_token_ = "mock-at";
  std::vector<std::pair<uint64_t, uint64_t>> recorded_ranges_;
};

// Minimal helper that mounts an OssFs instance over a MockCloudHttpServer.
struct MountedCloudFs {
  std::unique_ptr<BGVCpuObjStoreEnv> bg_env;
  std::unique_ptr<OssFs> fs;
  photon::Executor *executor = nullptr;
  CloudDriveStore *store = nullptr;

  ~MountedCloudFs() {
    fs.reset();
    bg_env.reset();
  }
};

std::unique_ptr<MountedCloudFs> mount_cloud_fs(
    Provider provider, uint16_t port, const std::string &temp_dir,
    uint64_t upload_chunk_size = 1280 * 1024,
    const std::string &journal_dir = {}, bool recover_on_mount = true,
    bool fast_retry = false) {
  CloudDriveConfig cfg;
  cfg.provider = provider;
  cfg.client_id = "test-cid";
  cfg.client_secret = "test-secret";
  cfg.refresh_token = "test-rt";
  cfg.token_url = "http://127.0.0.1:" + std::to_string(port) + "/token";
  if (provider == Provider::kBaidu) {
    cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port);
    cfg.upload_base_url = "http://127.0.0.1:" + std::to_string(port);
  } else {
    cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port) +
                       (provider == Provider::kGoogleDrive ? "/drive/v3" : "/v1.0");
    if (provider == Provider::kGoogleDrive) {
      cfg.upload_base_url =
          "http://127.0.0.1:" + std::to_string(port) + "/upload/drive/v3";
    }
  }
  cfg.tls_verify = false;
  cfg.upload_chunk_size = upload_chunk_size;
  cfg.journal_dir = journal_dir;
  cfg.recover_on_mount = recover_on_mount;
  std::string err;
  EXPECT_EQ(cfg.finalize(&err), 0) << err;

  ObjStoreOptions store_opts;
  store_opts.request_timeout_us = 10ULL * 1000 * 1000;
  store_opts.cloud_drive_shared =
      make_cloud_drive_shared(cfg, "", journal_dir.empty() ? "" : temp_dir);

  auto mounted = std::make_unique<MountedCloudFs>();
  mounted->bg_env = std::make_unique<BGVCpuObjStoreEnv>();
  auto *executor = new photon::Executor(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE,
                                       {}, EXECUTOR_QUEUE_OPTION);
  IObjStore *store = executor->perform([&]() {
    IObjStore *s = new_obj_store("", "", store_opts);
    if (fast_retry) {
      auto *cd = static_cast<CloudDriveStore *>(s);
      static_cast<CloudApiBase *>(cd->api())
          ->set_retry_policy(RetryPolicy{3, 1000, 5000});
    }
    return s;
  });
  mounted->executor = executor;
  mounted->store = static_cast<CloudDriveStore *>(store);
  mounted->bg_env->add_obj_store_env(executor, store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.temp_dir = temp_dir;
  fs_opts.temp_dir_free_bytes = 64ULL * 1024 * 1024;
  fs_opts.attr_timeout = 1;
  fs_opts.enable_admin_server = false;
  fs_opts.allow_rename_dir = true;
  fs_opts.rmdir_complete_empty_check = true;
  fs_opts.prefetch_concurrency = 0;

  BackgroundVCpuEnv bg{};
  bg.bg_obj_store_env = mounted->bg_env.get();
  mounted->fs = std::make_unique<OssFs>(fs_opts, bg);
  EXPECT_EQ(mounted->fs->init(), 0);
  return mounted;
}

std::vector<std::string> list_fs_dir(OssFs *fs, uint64_t dir_nodeid) {
  struct fuse_file_info fi {};
  EXPECT_EQ(fs->opendir(dir_nodeid, &fi), 0);
  std::vector<std::string> names;
  auto filler = [](void *ctx, uint64_t, const char *name, const struct stat *,
                   off_t) -> int {
    if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
      static_cast<std::vector<std::string> *>(ctx)->emplace_back(name);
    }
    return 0;
  };
  EXPECT_EQ(fs->readdir(dir_nodeid, 0, reinterpret_cast<void *>(fi.fh), filler,
                        &names, nullptr, true, nullptr),
            0);
  EXPECT_EQ(fs->releasedir(dir_nodeid, reinterpret_cast<void *>(fi.fh)), 0);
  return names;
}

std::string read_fs_file(OssFs *fs, uint64_t nodeid, size_t size) {
  void *fh = nullptr;
  bool keep = false;
  EXPECT_EQ(fs->open(nodeid, O_RDONLY, &fh, &keep), 0);
  std::string out;
  out.reserve(size);
  size_t off = 0;
  while (off < size) {
    ssize_t got = fs->read(
        nodeid, fh, std::min<size_t>(65536, size - off), off,
        [&](void *buf, size_t n) { out.append(static_cast<char *>(buf), n); });
    if (got <= 0) break;
    off += static_cast<size_t>(got);
  }
  EXPECT_EQ(fs->release(nodeid, fh), 0);
  return out;
}

std::string read_fs_range_open(OssFs *fs, uint64_t nodeid, void *fh, off_t off,
                               size_t size) {
  std::string out;
  out.reserve(size);
  size_t done = 0;
  while (done < size) {
    ssize_t got = fs->read(
        nodeid, fh, std::min<size_t>(65536, size - done), off + done,
        [&](void *buf, size_t n) { out.append(static_cast<char *>(buf), n); });
    if (got <= 0) break;
    done += static_cast<size_t>(got);
  }
  return out;
}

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
    auto m = mount_cloud_fs(Provider::kGoogleDrive, port, staging.path());
    auto entries = list_fs_dir(m->fs.get(), kMountPointNodeId);
    EXPECT_NE(std::find(entries.begin(), entries.end(), d1), entries.end());
    EXPECT_NE(std::find(entries.begin(), entries.end(), d2), entries.end());
  }
  // Remount and look up disambiguated names directly without readdir.
  auto m = mount_cloud_fs(Provider::kGoogleDrive, port, staging.path());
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

  auto m = mount_cloud_fs(Provider::kOneDrive, port, staging.path());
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

  auto m = mount_cloud_fs(Provider::kBaidu, port, staging.path(), 1024 * 1024);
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

class MockOAuthServer {
 public:
  ~MockOAuthServer() {
    sock_.reset();
    http_.reset();
  }

  uint16_t start() {
    sock_.reset(photon::net::new_tcp_socket_server());
    http_.reset(photon::net::http::new_http_server());
    sock_->timeout(10UL * 1000 * 1000);
    if (sock_->bind_v4localhost(0) < 0 || sock_->listen() < 0) return 0;
    http_->add_handler({this, &MockOAuthServer::handle});
    sock_->set_handler(http_->get_connection_handler());
    sock_->start_loop();
    return sock_->getsockname().port;
  }

  std::string last_token_body;
  int device_polls = 0;

 private:
  int handle(photon::net::http::Request &req,
             photon::net::http::Response &resp, std::string_view) {
    std::string target(req.target());
    std::string body;
    char buf[4096];
    while (true) {
      ssize_t n = req.read(buf, sizeof(buf));
      if (n <= 0) break;
      body.append(buf, n);
    }

    auto send_json = [&](int status, const std::string &j) {
      resp.set_result(status);
      resp.headers.insert("Content-Type", "application/json");
      resp.headers.content_length(j.size());
      resp.write(j.data(), j.size());
      return 0;
    };

    if (target == "/devicecode") {
      return send_json(200,
                       "{\"device_code\":\"dev-123\",\"user_code\":\"ABCD-1234\","
                       "\"verification_uri\":\"https://microsoft.com/devicelogin\","
                       "\"expires_in\":900,\"interval\":1}");
    }
    if (target == "/me/drive") {
      return send_json(200, "{\"id\":\"drv-999\",\"driveType\":\"personal\"}");
    }
    if (target == "/token") {
      last_token_body = body;
      if (body.find("device_code=dev-123") != std::string::npos ||
          (body.find("grant_type=device_token") != std::string::npos &&
           body.find("code=dev-123") != std::string::npos)) {
        device_polls++;
        if (device_polls == 1) {
          return send_json(400, "{\"error\":\"authorization_pending\"}");
        }
        if (device_polls == 2) {
          return send_json(400, "{\"error\":\"slow_down\"}");
        }
      }
      return send_json(200,
                       "{\"token_type\":\"Bearer\",\"scope\":\"Files.ReadWrite "
                       "offline_access\",\"expires_in\":3600,"
                       "\"access_token\":\"at-xyz\","
                       "\"refresh_token\":\"rt-xyz\"}");
    }
    return send_json(404, "{\"error\":\"not_found\"}");
  }

  std::unique_ptr<photon::net::ISocketServer> sock_;
  std::unique_ptr<photon::net::http::HTTPServer> http_;
};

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

static std::string read_local_file(const std::string &path) {
  std::ifstream ifs(path, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(ifs)),
                     std::istreambuf_iterator<char>());
}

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

namespace {

// Lightweight virtual UploadSource that serves deterministic bytes without
// allocating giant buffers (used to test Baidu 1024-slice -EFBIG guard).
class VirtualZeroUploadSource : public UploadSource {
 public:
  explicit VirtualZeroUploadSource(uint64_t sz) : size_(sz) {}
  uint64_t size() const override {
    return size_;
  }
  ssize_t pread(void *buf, size_t n, uint64_t offset) override {
    if (offset + n > size_) return -EINVAL;
    memset(buf, 0, n);
    return static_cast<ssize_t>(n);
  }

 private:
  uint64_t size_;
};

std::string generate_test_rsa_pem(EVP_PKEY **pub_out) {
  EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
  if (!kctx) return {};
  EVP_PKEY *pkey = nullptr;
  if (EVP_PKEY_keygen_init(kctx) != 1 ||
      EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) != 1 ||
      EVP_PKEY_keygen(kctx, &pkey) != 1) {
    EVP_PKEY_CTX_free(kctx);
    return {};
  }
  EVP_PKEY_CTX_free(kctx);

  BIO *bio = BIO_new(BIO_s_mem());
  PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
  char *data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string pem(data, static_cast<size_t>(len));
  BIO_free(bio);
  if (pub_out) {
    *pub_out = pkey;
  } else {
    EVP_PKEY_free(pkey);
  }
  return pem;
}

std::string base64url_decode_test(std::string_view in) {
  static const int8_t kDec[256] = {
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,62,-1,63,
      52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
      -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
      15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,63,
      -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
      41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
      -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
  };
  std::string out;
  uint32_t val = 0;
  int bits = -8;
  for (unsigned char c : in) {
    if (c == '=') break;
    int d = kDec[c];
    if (d < 0) continue;
    val = (val << 6) | static_cast<uint32_t>(d);
    bits += 6;
    if (bits >= 0) {
      out.push_back(static_cast<char>((val >> bits) & 0xFF));
      bits -= 8;
    }
  }
  return out;
}

}  // namespace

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

static std::string gzip_compress_for_test(std::string_view input) {
  z_stream zs {};
  EXPECT_EQ(deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 16 + MAX_WBITS,
                         8, Z_DEFAULT_STRATEGY),
            Z_OK);
  zs.next_in = reinterpret_cast<Bytef *>(const_cast<char *>(input.data()));
  zs.avail_in = static_cast<uInt>(input.size());
  std::string out;
  char buf[4096];
  int ret = Z_OK;
  while (ret == Z_OK) {
    zs.next_out = reinterpret_cast<Bytef *>(buf);
    zs.avail_out = sizeof(buf);
    ret = deflate(&zs, Z_FINISH);
    size_t produced = sizeof(buf) - zs.avail_out;
    if (produced > 0) out.append(buf, produced);
  }
  EXPECT_EQ(ret, Z_STREAM_END);
  deflateEnd(&zs);
  return out;
}

class LambdaHttpHandler : public photon::net::http::HTTPHandler {
 public:
  using Fn =
      std::function<int(photon::net::http::Request &, photon::net::http::Response &)>;
  explicit LambdaHttpHandler(Fn fn) : fn_(std::move(fn)) {}
  int handle_request(photon::net::http::Request &req,
                     photon::net::http::Response &resp,
                     std::string_view /*key*/) override {
    return fn_(req, resp);
  }

 private:
  Fn fn_;
};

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

static bool generate_test_ca_and_leaf(const std::string &san_value,
                                      std::string *ca_pem,
                                      std::string *leaf_cert_pem,
                                      std::string *leaf_key_pem) {
  auto make_rsa = []() -> EVP_PKEY * {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    return EVP_RSA_gen(2048);
#else
    EVP_PKEY *pk = EVP_PKEY_new();
    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    if (!pk || !rsa || !e || RSA_generate_key_ex(rsa, 2048, e, nullptr) != 1 ||
        EVP_PKEY_assign_RSA(pk, rsa) != 1) {
      BN_free(e);
      RSA_free(rsa);
      EVP_PKEY_free(pk);
      return nullptr;
    }
    BN_free(e);
    return pk;
#endif
  };
  auto cert_to_pem = [](X509 *x) -> std::string {
    BIO *bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, x);
    char *data = nullptr;
    long len = BIO_get_mem_data(bio, &data);
    std::string out(data, static_cast<size_t>(len));
    BIO_free(bio);
    return out;
  };
  auto key_to_pem = [](EVP_PKEY *pk) -> std::string {
    BIO *bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(bio, pk, nullptr, nullptr, 0, nullptr, nullptr);
    char *data = nullptr;
    long len = BIO_get_mem_data(bio, &data);
    std::string out(data, static_cast<size_t>(len));
    BIO_free(bio);
    return out;
  };
  auto add_ext = [](X509 *issuer, X509 *subj, int nid, const char *val) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, subj, nullptr, nullptr, 0);
    X509_EXTENSION *ex =
        X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char *>(val));
    if (!ex) return false;
    X509_add_ext(subj, ex, -1);
    X509_EXTENSION_free(ex);
    return true;
  };

  EVP_PKEY *ca_key = make_rsa();
  EVP_PKEY *leaf_key = make_rsa();
  X509 *ca = X509_new();
  X509 *leaf = X509_new();
  if (!ca_key || !leaf_key || !ca || !leaf) {
    EVP_PKEY_free(ca_key);
    EVP_PKEY_free(leaf_key);
    X509_free(ca);
    X509_free(leaf);
    return false;
  }

  X509_set_version(ca, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(ca), 1);
  X509_gmtime_adj(X509_get_notBefore(ca), -60);
  X509_gmtime_adj(X509_get_notAfter(ca), 3600);
  X509_set_pubkey(ca, ca_key);
  X509_NAME_add_entry_by_txt(
      X509_get_subject_name(ca), "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char *>("TestCA"), -1, -1, 0);
  X509_set_issuer_name(ca, X509_get_subject_name(ca));
  bool ok = add_ext(ca, ca, NID_basic_constraints, "critical,CA:TRUE") &&
            add_ext(ca, ca, NID_key_usage, "critical,keyCertSign,cRLSign") &&
            X509_sign(ca, ca_key, EVP_sha256()) > 0;

  X509_set_version(leaf, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(leaf), 2);
  X509_gmtime_adj(X509_get_notBefore(leaf), -60);
  X509_gmtime_adj(X509_get_notAfter(leaf), 3600);
  X509_set_pubkey(leaf, leaf_key);
  X509_NAME_add_entry_by_txt(
      X509_get_subject_name(leaf), "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char *>("leaf.test"), -1, -1, 0);
  X509_set_issuer_name(leaf, X509_get_subject_name(ca));
  ok = ok && add_ext(ca, leaf, NID_basic_constraints, "CA:FALSE") &&
       add_ext(ca, leaf, NID_subject_alt_name, san_value.c_str()) &&
       X509_sign(leaf, ca_key, EVP_sha256()) > 0;

  if (ok) {
    *ca_pem = cert_to_pem(ca);
    *leaf_cert_pem = cert_to_pem(leaf);
    *leaf_key_pem = key_to_pem(leaf_key);
  }
  EVP_PKEY_free(ca_key);
  EVP_PKEY_free(leaf_key);
  X509_free(ca);
  X509_free(leaf);
  return ok;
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
    EXPECT_TRUE(cfg.batch_meta_refresh);
    EXPECT_EQ(cfg.batch_meta_refresh_max_size, 20u);
    EXPECT_EQ(cfg.batch_meta_refresh_coalesce_ms, 0u);
  }
  // 2. Clamping and explicit disable + custom roundtrip.
  {
    CloudDriveConfig cfg;
    ASSERT_EQ(
        parse_cloud_drive_config(
            R"({"provider":"onedrive","client_id":"cid","refresh_token":"rt",)"
            R"("adaptive_prefetch":false,"adaptive_prefetch_initial_size":524288,)"
            R"("adaptive_prefetch_max_size":268435456,)"
            R"("batch_meta_refresh":false,"batch_meta_refresh_max_size":80,)"
            R"("batch_meta_refresh_coalesce_ms":15})",
            &cfg, &err),
        0)
        << err;
    EXPECT_FALSE(cfg.adaptive_prefetch);
    EXPECT_EQ(cfg.adaptive_prefetch_initial_size, 1ULL * 1024 * 1024);
    EXPECT_EQ(cfg.adaptive_prefetch_max_size, 128ULL * 1024 * 1024);
    EXPECT_FALSE(cfg.batch_meta_refresh);
    // OneDrive caps batch size at 20.
    EXPECT_EQ(cfg.batch_meta_refresh_max_size, 20u);
    EXPECT_EQ(cfg.batch_meta_refresh_coalesce_ms, 15u);

    CloudDriveConfig rt;
    ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &rt, &err), 0) << err;
    EXPECT_FALSE(rt.adaptive_prefetch);
    EXPECT_EQ(rt.adaptive_prefetch_initial_size, 1ULL * 1024 * 1024);
    EXPECT_EQ(rt.adaptive_prefetch_max_size, 128ULL * 1024 * 1024);
    EXPECT_FALSE(rt.batch_meta_refresh);
    EXPECT_EQ(rt.batch_meta_refresh_max_size, 20u);
    EXPECT_EQ(rt.batch_meta_refresh_coalesce_ms, 15u);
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

    // Prometheus /metrics exports CloudDrive runtime gauges!
    std::string prom = Metric::format_prometheus_metrics();
    EXPECT_NE(prom.find("ossfs2_cd_offline_mode 0"), std::string::npos);
    EXPECT_NE(prom.find("ossfs2_cd_id_cache_entries"), std::string::npos);
    EXPECT_NE(prom.find("ossfs2_cd_read_cache_bytes"), std::string::npos);
    EXPECT_NE(prom.find("ossfs2_cd_socketio_connected"), std::string::npos);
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

TEST(CloudDriveStoreTest, TryGetLocalCachePathBypassXattr) {
  TempDirGuard tmp("cd_store_bypass_xattr");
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
  const std::string payload = std::string(4096, 'M') + std::string(1536, 'N');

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
  item.id = "gd-bp-1";
  item.name = "bp.bin";
  item.is_dir = false;
  item.size = payload.size();
  item.version = "v42";
  shared->id_cache->put("/bp.bin", item);

  char buf[PATH_MAX] = {};
  // Cold cache -> -ENODATA (never -EAGAIN).
  EXPECT_EQ(store.try_get_cached_xattr(
                "/bp.bin", "user.clouddrive.local_cache_path", buf, sizeof(buf)),
            -ENODATA);

  // Fully cached -> returns exact canonical path; hidden from listxattr.
  std::string key =
      SparseReadCache::make_key(Provider::kGoogleDrive, "gd-bp-1", "v42");
  ASSERT_EQ(shared->read_cache->write_aligned_blocks(
                key, "gd-bp-1", payload.size(), 0, payload.data(),
                payload.size()),
            0);

  int needed = store.try_get_cached_xattr(
      "/bp.bin", "user.clouddrive.local_cache_path", nullptr, 0);
  ASSERT_GT(needed, 0);
  EXPECT_EQ(store.try_get_cached_xattr(
                "/bp.bin", "user.clouddrive.local_cache_path", buf, 4),
            -ERANGE);

  int got_len = store.try_get_cached_xattr(
      "/bp.bin", "user.clouddrive.local_cache_path", buf, sizeof(buf));
  ASSERT_EQ(got_len, needed);
  std::string cache_path(buf, static_cast<size_t>(got_len));
  int fd = ::open(cache_path.c_str(), O_RDONLY);
  ASSERT_GE(fd, 0);
  std::string readback(payload.size(), '\0');
  ASSERT_EQ(::pread(fd, readback.data(), payload.size(), 0),
            static_cast<ssize_t>(payload.size()));
  ::close(fd);
  EXPECT_EQ(readback, payload);

  // Hidden xattr must NOT appear in listxattr output.
  int ln = store.try_list_cached_xattr("/bp.bin", buf, sizeof(buf));
  ASSERT_GT(ln, 0);
  EXPECT_EQ(std::string(buf, static_cast<size_t>(ln))
                .find("user.clouddrive.local_cache_path"),
            std::string::npos);

  // Active async journal entry for /bp.bin must suppress bypass immediately.
  ASSERT_NE(shared->journal, nullptr);
  std::string updated = "updated";
  struct iovec uiov {
    updated.data(), updated.size()
  };
  IovecUploadSource usrc(&uiov, 1);
  UploadJournalEntry je;
  ASSERT_EQ(shared->journal->enqueue_async_upload("/bp.bin", "gd-bp-1", "root",
                                                  "bp.bin", "v42", &usrc, &je),
            0);
  EXPECT_EQ(store.try_get_cached_xattr(
                "/bp.bin", "user.clouddrive.local_cache_path", buf, sizeof(buf)),
            -ENODATA);
}

TEST(CloudDriveStoreTest, ParallelDownloadIntoSparseReadCache) {
  TempDirGuard tmp("cd_parallel_dl");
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
  cfg.read_cache_block_size = 64ULL * 1024;
  cfg.read_cache_max_bytes = 8ULL * 1024 * 1024;
  cfg.read_cache_read_ahead = 0;  // Parallel download works even with ra=0.
  cfg.parallel_download = true;
  cfg.parallel_download_threshold = 256ULL * 1024;
  cfg.parallel_download_concurrency = 4;
  cfg.parallel_download_chunk_size = 64ULL * 1024;
  cfg.parallel_download_max_bytes = 2ULL * 1024 * 1024;
  cfg.journal_dir = tmp.path() + "/journal";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  // Verify JSON serialization round-trip preserves parallel_download fields.
  CloudDriveConfig parsed;
  ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &parsed, &err), 0) << err;
  EXPECT_TRUE(parsed.parallel_download);
  EXPECT_EQ(parsed.parallel_download_threshold, 256ULL * 1024);
  EXPECT_EQ(parsed.parallel_download_concurrency, 4u);
  EXPECT_EQ(parsed.parallel_download_chunk_size, 64ULL * 1024);
  EXPECT_EQ(parsed.parallel_download_max_bytes, 2ULL * 1024 * 1024);

  auto shared = make_cloud_drive_shared(cfg);
  ASSERT_NE(shared->read_cache, nullptr);
  const size_t total_size = 512 * 1024;
  std::string payload(total_size, '\0');
  for (size_t i = 0; i < total_size; ++i) {
    payload[i] = static_cast<char>((i * 131 + 17) & 0xFF);
  }

  std::atomic<int> cur_inflight{0};
  std::atomic<int> max_inflight{0};
  std::atomic<int> range_gets{0};
  auto tr = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        if (req.url.find("alt=media") != std::string::npos) {
          int now = cur_inflight.fetch_add(1, std::memory_order_acq_rel) + 1;
          int prev = max_inflight.load(std::memory_order_relaxed);
          while (now > prev &&
                 !max_inflight.compare_exchange_weak(prev, now)) {
          }
          range_gets.fetch_add(1, std::memory_order_relaxed);
          std::this_thread::sleep_for(std::chrono::milliseconds(15));
          cur_inflight.fetch_sub(1, std::memory_order_acq_rel);

          size_t s = 0, e = payload.size() - 1;
          std::string rng = header_value(req.headers, "Range");
          if (rng.rfind("bytes=", 0) == 0) {
            auto dash = rng.find('-', 6);
            if (dash != std::string::npos) {
              s = static_cast<size_t>(std::stoull(rng.substr(6, dash - 6)));
              e = std::min(payload.size() - 1,
                           static_cast<size_t>(std::stoull(rng.substr(dash + 1))));
            }
          }
          resp.status = 206;
          resp.body = payload.substr(s, e - s + 1);
          return 0;
        }
        resp.status = 404;
        return 0;
      });
  auto api = new_google_drive_api(cfg, shared->tokens, std::move(tr),
                                  shared->provider_shared);
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

  DriveItem item;
  item.id = "gd-pdl-1";
  item.name = "big_pdl.bin";
  item.is_dir = false;
  item.size = payload.size();
  item.version = "v1";
  shared->id_cache->put("/big_pdl.bin", item);

  // Reading only block 0 [0, 4096) triggers 4-way parallel download of the
  // remaining 124 KiB into SparseReadCache.
  std::string first_blk(4096, '\0');
  struct iovec iov {
    first_blk.data(), first_blk.size()
  };
  ASSERT_EQ(store.get_object_range("/big_pdl.bin", &iov, 1, 0), 4096);
  EXPECT_EQ(first_blk, payload.substr(0, 4096));
  EXPECT_GE(max_inflight.load(), 2);

  // Entire 128 KiB file must now be 100% cached -> immediately eligible for
  // FUSE_PASSTHROUGH and libossfs2_bypass.so with zero further HTTP calls!
  const int gets_after_first = range_gets.load();
  int pt_fd = -1;
  std::string pt_ver;
  ASSERT_EQ(store.try_open_full_read_cache_fd("/big_pdl.bin", &pt_fd, &pt_ver),
            0);
  ASSERT_GE(pt_fd, 0);
  std::string full_read(total_size, '\0');
  ASSERT_EQ(::pread(pt_fd, full_read.data(), total_size, 0),
            static_cast<ssize_t>(total_size));
  ::close(pt_fd);
  EXPECT_EQ(full_read, payload);
  EXPECT_EQ(range_gets.load(), gets_after_first);
}

TEST(CloudDriveStoreTest, SmallFileSiblingPrefetchIntoSparseReadCache) {
  TempDirGuard tmp("cd_sf_prefetch");
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "sec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = static_cast<int64_t>(::time(nullptr)) + 3600;
  cfg.api_base_url = "https://gd.mock.local/drive/v3";
  cfg.read_cache = true;
  cfg.read_cache_dir = tmp.path() + "/rc";
  cfg.read_cache_block_size = 64ULL * 1024;
  cfg.read_cache_max_bytes = 16ULL * 1024 * 1024;
  cfg.read_cache_read_ahead = 0;
  cfg.small_file_prefetch = true;
  cfg.small_file_prefetch_max_size = 256ULL * 1024;
  cfg.small_file_prefetch_count = 6;
  cfg.small_file_prefetch_concurrency = 4;
  cfg.journal_dir = tmp.path() + "/journal";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  // Verify JSON serialization round-trip preserves small_file_prefetch knobs.
  CloudDriveConfig parsed;
  ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &parsed, &err), 0) << err;
  EXPECT_TRUE(parsed.small_file_prefetch);
  EXPECT_EQ(parsed.small_file_prefetch_max_size, 256ULL * 1024);
  EXPECT_EQ(parsed.small_file_prefetch_count, 6u);
  EXPECT_EQ(parsed.small_file_prefetch_concurrency, 4u);

  auto shared = make_cloud_drive_shared(cfg);
  ASSERT_NE(shared->read_cache, nullptr);

  constexpr int kNumFiles = 12;
  constexpr size_t kFileSize = 8192;
  std::unordered_map<std::string, std::string> id_to_blob;
  std::vector<DriveItem> children;
  for (int i = 0; i < kNumFiles; ++i) {
    char name_buf[32];
    snprintf(name_buf, sizeof(name_buf), "f_%02d.bin", i);
    std::string fid = "sf-id-" + std::to_string(i);
    std::string blob(kFileSize, '\0');
    for (size_t j = 0; j < kFileSize; ++j) {
      blob[j] = static_cast<char>((i * 29 + j * 13) & 0xFF);
    }
    id_to_blob[fid] = blob;
    DriveItem di;
    di.id = fid;
    di.name = name_buf;
    di.is_dir = false;
    di.size = kFileSize;
    di.version = "v1";
    children.push_back(di);
    shared->id_cache->put(std::string("/small/") + std::string(name_buf), di);
  }
  DriveItem dir_item;
  dir_item.id = "sf-dir";
  dir_item.name = "small";
  dir_item.is_dir = true;
  dir_item.version = "1";
  shared->id_cache->put("/small", dir_item);
  shared->id_cache->sync_dir_children("/small", children);

  std::atomic<int> cur_inflight{0};
  std::atomic<int> max_inflight{0};
  std::atomic<int> dl_calls{0};
  auto tr = std::make_unique<FakeHttpTransport>(
      [&](const FakeHttpTransport::RecordedRequest &req,
          HttpResponse &resp) -> int {
        auto pos = req.url.find("/files/");
        if (pos != std::string::npos &&
            req.url.find("alt=media") != std::string::npos) {
          std::string rest = req.url.substr(pos + 7);
          auto q = rest.find('?');
          std::string fid = (q == std::string::npos) ? rest : rest.substr(0, q);
          auto it = id_to_blob.find(fid);
          if (it != id_to_blob.end()) {
            int now = cur_inflight.fetch_add(1, std::memory_order_acq_rel) + 1;
            int prev = max_inflight.load(std::memory_order_relaxed);
            while (now > prev &&
                   !max_inflight.compare_exchange_weak(prev, now)) {
            }
            dl_calls.fetch_add(1, std::memory_order_relaxed);
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            cur_inflight.fetch_sub(1, std::memory_order_acq_rel);
            resp.status = 206;
            resp.body = it->second;
            return 0;
          }
        }
        resp.status = 404;
        return 0;
      });
  auto api = new_google_drive_api(cfg, shared->tokens, std::move(tr),
                                  shared->provider_shared);
  CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

  auto read_file = [&](int idx) -> std::string {
    char pbuf[64];
    snprintf(pbuf, sizeof(pbuf), "/small/f_%02d.bin", idx);
    std::string out(kFileSize, '\0');
    struct iovec iov {
      out.data(), out.size()
    };
    EXPECT_EQ(store.get_object_range(pbuf, &iov, 1, 0),
              static_cast<ssize_t>(kFileSize));
    return out;
  };

  // Single isolated read (streak=1) must NOT speculatively prefetch siblings.
  EXPECT_EQ(read_file(0), id_to_blob["sf-id-0"]);
  EXPECT_EQ(dl_calls.load(), 1);

  // Second consecutive read in same dir (streak=2) triggers concurrent sibling
  // prefetch for f_02..f_07 (count=6, concurrency=4) into SparseReadCache.
  EXPECT_EQ(read_file(1), id_to_blob["sf-id-1"]);
  EXPECT_GE(max_inflight.load(), 2);
  const int calls_after_wave1 = dl_calls.load();
  EXPECT_EQ(calls_after_wave1, 8);  // f_00 + f_01 + 6 siblings (f_02..f_07)

  // f_02..f_07 must now be 100% cached -> immediately ready for FUSE_PASSTHROUGH!
  for (int i = 2; i <= 7; ++i) {
    char pbuf[64];
    snprintf(pbuf, sizeof(pbuf), "/small/f_%02d.bin", i);
    int fd = -1;
    std::string ver;
    ASSERT_EQ(store.try_open_full_read_cache_fd(pbuf, &fd, &ver), 0) << pbuf;
    ASSERT_GE(fd, 0);
    std::string got(kFileSize, '\0');
    ASSERT_EQ(::pread(fd, got.data(), kFileSize, 0),
              static_cast<ssize_t>(kFileSize));
    ::close(fd);
    EXPECT_EQ(got, id_to_blob["sf-id-" + std::to_string(i)]);
  }
  EXPECT_EQ(dl_calls.load(), calls_after_wave1);

  // Midpoint hint (f_05.bin) must trigger the next sliding wave (f_08..f_11)!
  EXPECT_FALSE(store.should_hint_small_file_prefetch("/small/f_02.bin"));
  EXPECT_TRUE(store.should_hint_small_file_prefetch("/small/f_05.bin"));
  EXPECT_FALSE(store.should_hint_small_file_prefetch("/small/f_05.bin"));
  store.hint_small_file_prefetch("/small/f_05.bin");
  EXPECT_EQ(dl_calls.load(), kNumFiles);
  for (int i = 8; i < kNumFiles; ++i) {
    char pbuf[64];
    snprintf(pbuf, sizeof(pbuf), "/small/f_%02d.bin", i);
    int fd = -1;
    std::string ver;
    ASSERT_EQ(store.try_open_full_read_cache_fd(pbuf, &fd, &ver), 0) << pbuf;
    ::close(fd);
  }
}

TEST(CloudDriveConfigTest, HighSpeedIntranetNetworkProfileAndOptions) {
  CloudDriveConfig cfg;
  std::string err;
  // 1. Default profile keeps conservative WAN defaults.
  ASSERT_EQ(parse_cloud_drive_config(
                R"({"provider":"gdrive","client_id":"cid","client_secret":"cs","refresh_token":"rt"})",
                &cfg, &err),
            0)
      << err;
  EXPECT_EQ(cfg.network_profile, "default");
  EXPECT_EQ(cfg.http_io_buffer_size, 256ULL * 1024);
  EXPECT_EQ(cfg.http_max_host_connections, 16U);
  EXPECT_EQ(cfg.http_max_cached_connections, 64U);
  EXPECT_EQ(cfg.curl_multi_shards, 1U);
  EXPECT_TRUE(cfg.http_tcp_nodelay);
  EXPECT_FALSE(cfg.http_bulk_use_http1);
  EXPECT_FALSE(cfg.enable_ktls);
  EXPECT_TRUE(cfg.enable_zero_copy);
  EXPECT_TRUE(cfg.tls_session_cache);
  EXPECT_EQ(cfg.parallel_download_concurrency, 4U);
  EXPECT_EQ(cfg.parallel_download_chunk_size, 4ULL * 1024 * 1024);

  // 2. Intranet profile auto-scales buffers, connections, shards, parallel
  //    download sizing, and bulk HTTP/1.1 striping.
  ASSERT_EQ(parse_cloud_drive_config(
                R"({
                  "provider":"onedrive","client_id":"cid","refresh_token":"rt",
                  "network_profile":"intranet",
                  "bind_ips":"127.0.0.1, [::1], bad-ip",
                  "http_sock_rcvbuf":16777216,
                  "http_sock_sndbuf":16777216,
                  "enable_ktls":true
                })",
                &cfg, &err),
            0)
      << err;
  EXPECT_EQ(cfg.network_profile, "intranet");
  EXPECT_EQ(cfg.http_io_buffer_size, 512ULL * 1024);
  EXPECT_EQ(cfg.http_max_host_connections, 64U);
  EXPECT_EQ(cfg.http_max_cached_connections, 256U);
  EXPECT_EQ(cfg.curl_multi_shards, 1U);
  EXPECT_TRUE(cfg.http_bulk_use_http1);
  EXPECT_EQ(cfg.parallel_download_concurrency, 16U);
  EXPECT_EQ(cfg.parallel_download_chunk_size, 16ULL * 1024 * 1024);
  EXPECT_EQ(cfg.http_sock_rcvbuf, 16U * 1024 * 1024);
  EXPECT_EQ(cfg.http_sock_sndbuf, 16U * 1024 * 1024);
  EXPECT_TRUE(cfg.enable_ktls);

  // Round-trip through to_json() preserves all high-speed tuning fields.
  std::string serialized = cfg.to_json();
  CloudDriveConfig cfg2;
  ASSERT_EQ(parse_cloud_drive_config(serialized, &cfg2, &err), 0) << err;
  EXPECT_EQ(cfg2.network_profile, "intranet");
  EXPECT_EQ(cfg2.bind_ips, cfg.bind_ips);
  EXPECT_EQ(cfg2.http_sock_rcvbuf, cfg.http_sock_rcvbuf);
  EXPECT_EQ(cfg2.enable_ktls, true);

  // 3. Explicit overrides & upper bounds clamping.
  ASSERT_EQ(parse_cloud_drive_config(
                R"({
                  "provider":"gdrive","client_id":"cid","client_secret":"cs","refresh_token":"rt",
                  "network_profile":"intranet",
                  "parallel_download_concurrency":99,
                  "parallel_download_chunk_size":134217728,
                  "http_max_host_connections":9999,
                  "curl_multi_shards":99,
                  "http_bulk_use_http1":false,
                  "enable_zero_copy":false
                })",
                &cfg, &err),
            0)
      << err;
  EXPECT_EQ(cfg.parallel_download_concurrency, 32U);
  EXPECT_EQ(cfg.parallel_download_chunk_size, 64ULL * 1024 * 1024);
  EXPECT_EQ(cfg.http_max_host_connections, 512U);
  EXPECT_EQ(cfg.curl_multi_shards, 16U);
  EXPECT_FALSE(cfg.http_bulk_use_http1);
  EXPECT_FALSE(cfg.enable_zero_copy);

  // 4. Invalid profile rejected cleanly.
  EXPECT_EQ(parse_cloud_drive_config(
                R"({"provider":"onedrive","client_id":"cid","refresh_token":"rt","network_profile":"mars"})",
                &cfg, &err),
            -EINVAL);

  // 5. parse_bind_ips_csv filters invalid entries and strips IPv6 brackets.
  auto ips = parse_bind_ips_csv("127.0.0.1, [::1]; invalid_host  10.0.0.2");
  ASSERT_EQ(ips.size(), 3U);
  EXPECT_EQ(ips[0], "127.0.0.1");
  EXPECT_EQ(ips[1], "::1");
  EXPECT_EQ(ips[2], "10.0.0.2");

  // 6. kernel_tls_supported() executes cleanly without error.
  (void)kernel_tls_supported();
}

TEST(CloudDriveTransportTest, PhotonDirectIovecSinkAndZeroCopySendfileSplice) {
  INIT_PHOTON();

  constexpr size_t kPayloadSize = 512 * 1024;  // 512 KiB (>= 256 KiB zero-copy)
  std::string expected(kPayloadSize, '\0');
  for (size_t i = 0; i < kPayloadSize; ++i) {
    expected[i] = static_cast<char>((i * 131 + 17) & 0xFF);
  }
  std::mutex rx_mu;
  std::string uploaded_body;
  std::atomic<int> accepted_conns{0};
  std::atomic<bool> stop_srv{false};

  int lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(lfd, 0);
  int one = 1;
  ASSERT_EQ(::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)), 0);
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  ASSERT_EQ(::bind(lfd, reinterpret_cast<struct sockaddr *>(&addr),
                   sizeof(addr)),
            0);
  ASSERT_EQ(::listen(lfd, 16), 0);
  socklen_t alen = sizeof(addr);
  ASSERT_EQ(::getsockname(lfd, reinterpret_cast<struct sockaddr *>(&addr),
                          &alen),
            0);
  uint16_t port = ntohs(addr.sin_port);

  auto send_all_fd = [](int fd, const char *p, size_t n) -> bool {
    size_t off = 0;
    while (off < n) {
      ssize_t w = ::send(fd, p + off, n - off, MSG_NOSIGNAL);
      if (w <= 0) {
        if (w < 0 && errno == EINTR) continue;
        return false;
      }
      off += static_cast<size_t>(w);
    }
    return true;
  };

  std::thread srv_th([&]() {
    while (!stop_srv.load(std::memory_order_acquire)) {
      fd_set rfds;
      FD_ZERO(&rfds);
      FD_SET(lfd, &rfds);
      struct timeval tv {0, 50000};
      int s = ::select(lfd + 1, &rfds, nullptr, nullptr, &tv);
      if (s <= 0) continue;
      int cfd = ::accept(lfd, nullptr, nullptr);
      if (cfd < 0) continue;
      accepted_conns.fetch_add(1, std::memory_order_relaxed);
      std::string buf;
      char tmp[16384];
      while (!stop_srv.load(std::memory_order_acquire)) {
        auto recv_cancelable = [&](char *dst, size_t cap) -> ssize_t {
          while (!stop_srv.load(std::memory_order_acquire)) {
            fd_set crfds;
            FD_ZERO(&crfds);
            FD_SET(cfd, &crfds);
            struct timeval ctv {0, 50000};
            int sr = ::select(cfd + 1, &crfds, nullptr, nullptr, &ctv);
            if (sr < 0) {
              if (errno == EINTR) continue;
              return -1;
            }
            if (sr == 0) continue;
            return ::recv(cfd, dst, cap, 0);
          }
          return 0;
        };
        size_t hend = buf.find("\r\n\r\n");
        while (hend == std::string::npos) {
          ssize_t r = recv_cancelable(tmp, sizeof(tmp));
          if (r <= 0) goto conn_done;
          buf.append(tmp, static_cast<size_t>(r));
          hend = buf.find("\r\n\r\n");
        }
        std::string hdrs = buf.substr(0, hend);
        size_t cl = 0;
        size_t cp = hdrs.find("Content-Length:");
        if (cp == std::string::npos) cp = hdrs.find("content-length:");
        if (cp != std::string::npos) {
          cl = std::strtoull(hdrs.c_str() + cp + 15, nullptr, 10);
        }
        while (buf.size() < hend + 4 + cl) {
          ssize_t r = recv_cancelable(tmp, sizeof(tmp));
          if (r <= 0) goto conn_done;
          buf.append(tmp, static_cast<size_t>(r));
        }
        std::string body = buf.substr(hend + 4, cl);
        buf.erase(0, hend + 4 + cl);

        if (hdrs.rfind("GET /big", 0) == 0) {
          char rh[256];
          int rn = snprintf(rh, sizeof(rh),
                            "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n"
                            "Connection: keep-alive\r\n\r\n",
                            expected.size());
          if (!send_all_fd(cfd, rh, static_cast<size_t>(rn)) ||
              !send_all_fd(cfd, expected.data(), expected.size())) {
            break;
          }
        } else if (hdrs.rfind("PUT /up", 0) == 0) {
          {
            std::lock_guard<std::mutex> lk(rx_mu);
            uploaded_body = std::move(body);
          }
          const char *resp_s =
              "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n"
              "Connection: keep-alive\r\n\r\n{\"ok\":123}";
          if (!send_all_fd(cfd, resp_s, strlen(resp_s))) break;
        } else {
          const char *resp_s =
              "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n"
              "Connection: keep-alive\r\n\r\n";
          if (!send_all_fd(cfd, resp_s, strlen(resp_s))) break;
        }
      }
    conn_done:
      ::close(cfd);
    }
  });
  DEFER({
    stop_srv.store(true, std::memory_order_release);
    ::shutdown(lfd, SHUT_RDWR);
    if (srv_th.joinable()) srv_th.join();
    ::close(lfd);
  });

  PhotonTransportOptions topts;
  topts.verify_peer = false;
  topts.io_buffer_size = 256 * 1024;
  topts.enable_zero_copy = true;
  topts.bind_ips = {"127.0.0.1"};
  PhotonHttpTransport transport(topts);

  // 1. P0 Direct zero-extra-copy download into multi-segment IovecSink.
  {
    std::string p1(100 * 1024, '\0');
    std::string p2(200 * 1024, '\0');
    std::string p3(kPayloadSize - 300 * 1024, '\0');
    struct iovec iovs[3] = {
        {p1.data(), p1.size()},
        {p2.data(), p2.size()},
        {p3.data(), p3.size()},
    };
    IovecSink sink(iovs, 3);
    HttpRequest req;
    req.method = HttpMethod::kGet;
    req.url = "http://127.0.0.1:" + std::to_string(port) + "/big";
    req.sink = &sink;
    HttpResponse resp;
    ASSERT_EQ(transport.send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
    EXPECT_EQ(resp.sink_bytes, kPayloadSize);
    EXPECT_EQ(p1 + p2 + p3, expected);
    auto st = transport.transport_stats();
    EXPECT_GE(st.direct_iov_reads, 1U);
    EXPECT_EQ(st.direct_iov_bytes, kPayloadSize);
  }

  // 2. P0 Direct IovecSink overflow still returns -EIO cleanly.
  {
    std::string tiny(1024, '\0');
    struct iovec iov {
      tiny.data(), tiny.size()
    };
    IovecSink sink(&iov, 1);
    HttpRequest req;
    req.method = HttpMethod::kGet;
    req.url = "http://127.0.0.1:" + std::to_string(port) + "/big";
    req.sink = &sink;
    HttpResponse resp;
    EXPECT_EQ(transport.send(req, resp), -EIO);
  }

  // 3. P0 Zero-extra-copy IovecUploadSource via writev().
  {
    struct iovec up_iov[2] = {
        {const_cast<char *>(expected.data()), 128 * 1024},
        {const_cast<char *>(expected.data()) + 128 * 1024,
         kPayloadSize - 128 * 1024},
    };
    IovecUploadSource src(up_iov, 2);
    HttpRequest req;
    req.method = HttpMethod::kPut;
    req.url = "http://127.0.0.1:" + std::to_string(port) + "/up";
    req.body_source = &src;
    req.body_offset = 0;
    req.body_size = kPayloadSize;
    HttpResponse resp;
    ASSERT_EQ(transport.send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
    EXPECT_EQ(resp.body, "{\"ok\":123}");
    std::lock_guard<std::mutex> lk(rx_mu);
    EXPECT_EQ(uploaded_body, expected);
  }

  // 4. P2 Kernel Zero-Copy sendfile() upload (FdUploadSource) + splice()
  //    download (FdSink) + keep-alive pool reuse!
  char up_tpl[] = "/tmp/ossfs2_zc_up_XXXXXX";
  int up_fd = ::mkstemp(up_tpl);
  ASSERT_GE(up_fd, 0);
  ::unlink(up_tpl);
  DEFER(::close(up_fd));
  ASSERT_EQ(::pwrite(up_fd, expected.data(), expected.size(), 0),
            static_cast<ssize_t>(expected.size()));

  {
    FdUploadSource fd_src(up_fd, 0, kPayloadSize);
    HttpRequest req;
    req.method = HttpMethod::kPut;
    req.url = "http://127.0.0.1:" + std::to_string(port) + "/up";
    req.body_source = &fd_src;
    req.body_offset = 0;
    req.body_size = kPayloadSize;
    HttpResponse resp;
    ASSERT_EQ(transport.send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
    EXPECT_EQ(resp.body, "{\"ok\":123}");
    auto st = transport.transport_stats();
    EXPECT_GE(st.zero_copy_sendfile_bytes, kPayloadSize);
    std::lock_guard<std::mutex> lk(rx_mu);
    EXPECT_EQ(uploaded_body, expected);
  }

  char dl_tpl[] = "/tmp/ossfs2_zc_dl_XXXXXX";
  int dl_fd = ::mkstemp(dl_tpl);
  ASSERT_GE(dl_fd, 0);
  ::unlink(dl_tpl);
  DEFER(::close(dl_fd));

  int conns_before = accepted_conns.load();
  for (int pass = 0; pass < 2; ++pass) {
    FdSink fd_sink(dl_fd, 0, kPayloadSize);
    HttpRequest req;
    req.method = HttpMethod::kGet;
    req.url = "http://127.0.0.1:" + std::to_string(port) + "/big";
    req.sink = &fd_sink;
    HttpResponse resp;
    ASSERT_EQ(transport.send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
    EXPECT_EQ(resp.sink_bytes, kPayloadSize);
    std::string got(kPayloadSize, '\0');
    ASSERT_EQ(::pread(dl_fd, got.data(), got.size(), 0),
              static_cast<ssize_t>(got.size()));
    EXPECT_EQ(got, expected);
  }
  auto st_final = transport.transport_stats();
  EXPECT_GE(st_final.zero_copy_splice_bytes, kPayloadSize);
  // Keep-alive socket returned cleanly to TCPSocketPool across zero-copy ops.
  EXPECT_LE(accepted_conns.load() - conns_before, 1);
}

TEST(CloudDriveTransportTest, CurlMultiShardNativeEpollBindIpsAndBulkHttp1) {
  ASSERT_TRUE(curl_http_transport_supported());
  INIT_PHOTON();

  MockCloudHttpServer server(Provider::kGoogleDrive);
  std::string blob(256 * 1024, 'Z');
  for (size_t i = 0; i < blob.size(); ++i) {
    blob[i] = static_cast<char>((i * 41 + 9) & 0xFF);
  }
  server.add_node({"blob-1", "blob.bin", "root-id", false, false, blob, "v1"});
  uint16_t port = server.start();
  ASSERT_NE(port, 0);

  PhotonTransportOptions topts;
  topts.verify_peer = false;
  topts.curl_multi_shards = 4;
  topts.max_host_connections = 64;
  topts.max_cached_connections = 128;
  topts.io_buffer_size = 512 * 1024;
  topts.tcp_nodelay = true;
  topts.sock_rcvbuf = 512 * 1024;
  topts.sock_sndbuf = 512 * 1024;
  topts.bind_ips = {"127.0.0.1"};
  topts.bulk_use_http1 = true;
  topts.enable_ktls = true;
  auto transport = new_curl_http_transport(topts, /*enable_http2=*/true);
  ASSERT_NE(transport, nullptr);

  // 1. Concurrent Photon coroutines across 4 native-epoll shards.
  constexpr int kReqs = 16;
  photon::semaphore done(0);
  std::atomic<int> ok_cnt{0};
  for (int i = 0; i < kReqs; ++i) {
    photon::thread_create11([&, i]() {
      DEFER(done.signal(1));
      if (i % 2 == 0) {
        std::string out(blob.size(), '\0');
        struct iovec iov {
          out.data(), out.size()
        };
        IovecSink sink(&iov, 1);
        HttpRequest req;
        req.method = HttpMethod::kGet;
        req.url = "http://127.0.0.1:" + std::to_string(port) +
                  "/drive/v3/files/blob-1?alt=media";
        req.add_header("Authorization", "Bearer mock-tok");
        req.sink = &sink;
        HttpResponse resp;
        if (transport->send(req, resp) == 0 && resp.ok() && out == blob) {
          ok_cnt.fetch_add(1, std::memory_order_relaxed);
        }
      } else {
        HttpRequest req;
        req.method = HttpMethod::kGet;
        req.url =
            "http://127.0.0.1:" + std::to_string(port) + "/mock_echo_auth";
        HttpResponse resp;
        if (transport->send(req, resp) == 0 && resp.status == 200) {
          ok_cnt.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  done.wait(kReqs);
  EXPECT_EQ(ok_cnt.load(), kReqs);

  // 2. Plain OS std::threads (non-Photon waiters) also share the same
  //    multi-shard native-epoll engine cleanly! Wait via photon::semaphore so
  //    this Photon vCPU keeps driving MockCloudHttpServer while OS threads run.
  std::atomic<int> os_ok{0};
  photon::semaphore os_done(0);
  std::vector<std::thread> ths;
  for (int i = 0; i < 8; ++i) {
    ths.emplace_back([&]() {
      DEFER(os_done.signal(1));
      HttpRequest req;
      req.method = HttpMethod::kGet;
      req.url = "http://127.0.0.1:" + std::to_string(port) + "/mock_echo_auth";
      HttpResponse resp;
      if (transport->send(req, resp) == 0 && resp.status == 200) {
        os_ok.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }
  os_done.wait(8);
  for (auto &t : ths) t.join();
  EXPECT_EQ(os_ok.load(), 8);

  auto st = transport->transport_stats();
  EXPECT_EQ(st.curl_shards, 4U);
  EXPECT_EQ(st.total_requests, static_cast<uint64_t>(kReqs + 8));
}

TEST(CloudDriveTransportTest, PhotonTls13AndClientSessionResumption) {
  INIT_PHOTON();
  TempDirGuard tmp("cd_tls13_sess");
  std::string ca_pem, leaf_cert, leaf_key;
  ASSERT_TRUE(
      generate_test_ca_and_leaf("IP:127.0.0.1", &ca_pem, &leaf_cert, &leaf_key));
  std::string ca_path = tmp.path() + "/ca.pem";
  std::string cert_path = tmp.path() + "/cert.pem";
  std::string key_path = tmp.path() + "/key.pem";
  {
    std::ofstream(ca_path) << ca_pem;
    std::ofstream(cert_path) << leaf_cert;
    std::ofstream(key_path) << leaf_key;
  }

  SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
  ASSERT_NE(sctx, nullptr);
  DEFER(SSL_CTX_free(sctx));
  SSL_CTX_set_min_proto_version(sctx, TLS1_2_VERSION);
  ASSERT_EQ(SSL_CTX_use_certificate_file(sctx, cert_path.c_str(),
                                         SSL_FILETYPE_PEM),
            1);
  ASSERT_EQ(
      SSL_CTX_use_PrivateKey_file(sctx, key_path.c_str(), SSL_FILETYPE_PEM), 1);

  int lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(lfd, 0);
  int one = 1;
  ASSERT_EQ(::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)), 0);
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ASSERT_EQ(::bind(lfd, reinterpret_cast<struct sockaddr *>(&addr),
                   sizeof(addr)),
            0);
  ASSERT_EQ(::listen(lfd, 8), 0);
  socklen_t alen = sizeof(addr);
  ASSERT_EQ(::getsockname(lfd, reinterpret_cast<struct sockaddr *>(&addr),
                          &alen),
            0);
  uint16_t port = ntohs(addr.sin_port);

  std::atomic<int> tls13_handshakes{0};
  std::atomic<int> resumed_handshakes{0};
  std::atomic<bool> stop{false};
  std::thread srv([&]() {
    while (!stop.load(std::memory_order_acquire)) {
      fd_set rfds;
      FD_ZERO(&rfds);
      FD_SET(lfd, &rfds);
      struct timeval tv {0, 50000};
      if (::select(lfd + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;
      int cfd = ::accept(lfd, nullptr, nullptr);
      if (cfd < 0) continue;
      SSL *ssl = SSL_new(sctx);
      SSL_set_fd(ssl, cfd);
      if (SSL_accept(ssl) == 1) {
        if (SSL_version(ssl) == TLS1_3_VERSION) {
          tls13_handshakes.fetch_add(1, std::memory_order_relaxed);
        }
        if (SSL_session_reused(ssl) == 1) {
          resumed_handshakes.fetch_add(1, std::memory_order_relaxed);
        }
        char buf[1024];
        if (SSL_read(ssl, buf, sizeof(buf)) > 0) {
          const char *resp =
              "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
              "Connection: close\r\n\r\nOK";
          SSL_write(ssl, resp, static_cast<int>(strlen(resp)));
        }
        SSL_shutdown(ssl);
      }
      SSL_free(ssl);
      ::close(cfd);
    }
  });
  DEFER({
    stop.store(true, std::memory_order_release);
    ::shutdown(lfd, SHUT_RDWR);
    if (srv.joinable()) srv.join();
    ::close(lfd);
  });

  PhotonTransportOptions topts;
  topts.verify_peer = true;
  topts.ca_file = ca_path;
  PhotonHttpTransport transport(topts);

  // Two sequential HTTPS requests; server sends Connection: close so request 2
  // must open a brand-new TCP+TLS connection and resume the TLS 1.3 ticket!
  for (int i = 0; i < 2; ++i) {
    HttpRequest req;
    req.method = HttpMethod::kGet;
    req.url = "https://127.0.0.1:" + std::to_string(port) + "/ping";
    HttpResponse resp;
    ASSERT_EQ(transport.send(req, resp), 0) << "req " << i;
    EXPECT_EQ(resp.status, 200);
    EXPECT_EQ(resp.body, "OK");
  }
  EXPECT_EQ(tls13_handshakes.load(), 2);
  EXPECT_GE(resumed_handshakes.load(), 1);
}

TEST(CloudDriveMockServerTest,
     Batch1C1WritePassthroughPreservedAcrossInternalWriterClose) {
  INIT_PHOTON();
  MockCloudHttpServer server(Provider::kGoogleDrive);
  uint16_t port = server.start();
  ASSERT_GT(port, 0);

  TempDirGuard staging("cd_b1_c1_stg");
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = static_cast<int64_t>(::time(nullptr)) + 3600;
  cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port) + "/drive/v3";
  cfg.upload_base_url =
      "http://127.0.0.1:" + std::to_string(port) + "/upload/drive/v3";
  cfg.streaming_upload = false;
  cfg.read_cache = false;
  cfg.change_poll_interval_sec = 0;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  ObjStoreOptions store_opts;
  store_opts.request_timeout_us = 10ULL * 1000 * 1000;
  store_opts.cloud_drive_shared = make_cloud_drive_shared(cfg);

  auto bg_env = std::make_unique<BGVCpuObjStoreEnv>();
  auto *executor = new photon::Executor(
      OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE, {}, EXECUTOR_QUEUE_OPTION);
  IObjStore *store =
      executor->perform([&]() { return new_obj_store("", "", store_opts); });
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

  uint64_t nid = 0;
  void *fh = nullptr;
  struct stat st {};
  ASSERT_EQ(fs->creat(kMountPointNodeId, "pt_c1.bin",
                      O_CREAT | O_RDWR | O_TRUNC, 0644, 0, 0, 0, &nid, &st,
                      &fh),
            0);

  int backing_fd = -1;
  std::string pt_ver;
  ASSERT_EQ(fs->try_open_write_passthrough_backing_fd(
                nid, fh, O_CREAT | O_RDWR | O_TRUNC, &backing_fd, &pt_ver),
            0);
  ASSERT_GE(backing_fd, 0);
  DEFER(::close(backing_fd));

  // 1. Write 32 KiB directly to staging backing_fd (simulating kernel
  //    FUSE_PASSTHROUGH write without FUSE_WRITE).
  std::string part0(32 * 1024, 'P');
  ASSERT_EQ(::pwrite(backing_fd, part0.data(), part0.size(), 0),
            static_cast<ssize_t>(part0.size()));

  // 2. Truncate via setattr -> random_write_truncate creates and closes a
  //    transient internal OssRandomWriter; this MUST NOT clear
  //    write_passthrough_active on the live passthrough handle.
  struct stat tr_st {};
  tr_st.st_size = 16 * 1024;
  ASSERT_EQ(fs->setattr(nid, &tr_st, FUSE_SET_ATTR_SIZE), 0);

  // 3. Flush/sync the 16 KiB prefix so inode->is_dirty becomes false.
  ASSERT_EQ(fs->fsync(nid, fh, 0), 0);

  // 4. Write 24 KiB tail directly to backing_fd (total 40 KiB). Because
  //    write_passthrough_active is still owned by fh, getattr and final flush
  //    must reconcile via fstat(backing_fd) and upload the tail.
  std::string part1(24 * 1024, 'Q');
  ASSERT_EQ(::pwrite(backing_fd, part1.data(), part1.size(), 16 * 1024),
            static_cast<ssize_t>(part1.size()));

  struct stat live_st {};
  ASSERT_EQ(fs->getattr(nid, &live_st), 0);
  EXPECT_EQ(live_st.st_size, 40 * 1024);

  ASSERT_EQ(fs->flush(nid, fh), 0);
  ASSERT_EQ(fs->release(nid, fh), 0);

  // Verify the full 40 KiB content (16 KiB 'P' + 24 KiB 'Q') was uploaded.
  void *rfh = nullptr;
  bool unused_keep = false;
  ASSERT_EQ(fs->open(nid, O_RDONLY, &rfh, &unused_keep), 0);
  std::string got = read_fs_range_open(fs.get(), nid, rfh, 0, 40 * 1024);
  ASSERT_EQ(fs->release(nid, rfh), 0);
  EXPECT_EQ(got, part0.substr(0, 16 * 1024) + part1);

  fs.reset();
  bg_env.reset();
}

TEST(CloudDriveJournalTest,
     Batch1C2RecoveryKeepsNewerWriteOverPromotedInflight) {
  TempDirGuard tmp("cd_b1_c2_journal");
  auto write_raw = [&](const std::string &id, const std::string &path,
                       const std::string &payload, JournalState st,
                       time_t created_at, time_t updated_at,
                       time_t next_retry_at) {
    std::string dpath = tmp.path() + "/" + id + ".data";
    int dfd = ::open(dpath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    ASSERT_GE(dfd, 0);
    ASSERT_EQ(::write(dfd, payload.data(), payload.size()),
              static_cast<ssize_t>(payload.size()));
    ::close(dfd);

    const char *st_str =
        (st == JournalState::kUploading) ? "uploading" : "retry_pending";
    std::string body =
        "{\"entry_id\":\"" + id + "\",\"provider\":\"onedrive\",\"path\":\"" +
        path + "\",\"name\":\"doc.bin\",\"file_size\":" +
        std::to_string(payload.size()) + ",\"state\":\"" + st_str +
        "\",\"created_at\":" + std::to_string(created_at) +
        ",\"updated_at\":" + std::to_string(updated_at) +
        ",\"next_retry_at\":" + std::to_string(next_retry_at) + "}\n";
    std::string jpath = tmp.path() + "/" + id + ".json";
    int jfd = ::open(jpath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    ASSERT_GE(jfd, 0);
    ASSERT_EQ(::write(jfd, body.data(), body.size()),
              static_cast<ssize_t>(body.size()));
    ::close(jfd);
  };

  // Older in-flight upload A vs newer queued write B for the same path.
  // Before fix: promoting A overwrote A.updated_at = now, causing A to beat B
  // and delete B's newest payload on recovery!
  write_raw("1000000_1_1", "/doc.bin", "OLD_INFLIGHT",
            JournalState::kUploading, 1000, 1000, 0);
  write_raw("1005000_1_2", "/doc.bin", "NEW_QUEUED_WRITE",
            JournalState::kRetryPending, 1005, 1005, 0);

  // Same-second tie-break: A has newer updated_at from a checkpoint update,
  // but B has a later entry_id ms/seq within the same created_at second.
  write_raw("2000100_1_1", "/same_sec.bin", "OLDER_SAME_SEC",
            JournalState::kUploading, 2000, 2999, 0);
  write_raw("2000200_1_2", "/same_sec.bin", "NEWER_SAME_SEC",
            JournalState::kRetryPending, 2000, 2000, 0);

  UploadJournal journal(tmp.path(), Provider::kOneDrive);
  ASSERT_EQ(journal.init(), 0);
  auto entries = journal.list_entries();
  ASSERT_EQ(entries.size(), 2u);

  std::unordered_map<std::string, UploadJournalEntry> by_path;
  for (const auto &e : entries) by_path[e.path] = e;
  ASSERT_EQ(by_path.count("/doc.bin"), 1u);
  EXPECT_EQ(by_path["/doc.bin"].entry_id, "1005000_1_2");
  EXPECT_EQ(by_path["/doc.bin"].file_size, strlen("NEW_QUEUED_WRITE"));
  EXPECT_NE(::access((tmp.path() + "/1000000_1_1.data").c_str(), F_OK), 0);
  EXPECT_EQ(::access((tmp.path() + "/1005000_1_2.data").c_str(), F_OK), 0);

  ASSERT_EQ(by_path.count("/same_sec.bin"), 1u);
  EXPECT_EQ(by_path["/same_sec.bin"].entry_id, "2000200_1_2");
  EXPECT_NE(::access((tmp.path() + "/2000100_1_1.data").c_str(), F_OK), 0);
}

TEST(CloudDriveReadCacheTest,
     Batch1C3DataSyncedBeforeMetaAndH1TombstoneEvictionNoCorruption) {
  TempDirGuard tmp("cd_b1_c3_h1_rc");
  const uint64_t kBs = 4096;
  const uint64_t kFileSize = 8192;

  // C3: Even with fsync_writes=false, persist_meta_file must fdatasync .sparse
  // first and never publish a .meta file if .sparse is missing/evicted.
  {
    SparseReadCache rc(tmp.path(), 64 * 1024, kBs, 0, /*fsync_writes=*/false);
    ASSERT_EQ(rc.init(), 0);
    std::string k = SparseReadCache::make_key(Provider::kOneDrive, "c3", "v1");
    std::string b0(kBs, 'C'), b1(kBs, '3');

    SparseReadCache::DirectWriteHandle h;
    ASSERT_EQ(rc.begin_direct_write(k, "c3", kFileSize, 0, kBs, &h), 0);
    ASSERT_EQ(::pwrite(h.fd, b0.data(), b0.size(), 0),
              static_cast<ssize_t>(b0.size()));
    ASSERT_EQ(rc.commit_direct_write(&h, b0.size()), 0);

    ASSERT_EQ(rc.begin_direct_write(k, "c3", kFileSize, kBs, kBs, &h), 0);
    ASSERT_EQ(::pwrite(h.fd, b1.data(), b1.size(), kBs),
              static_cast<ssize_t>(b1.size()));
    ASSERT_EQ(rc.commit_direct_write(&h, b1.size()), 0);
    rc.flush_dirty_meta();
  }
  {
    SparseReadCache rc2(tmp.path(), 64 * 1024, kBs, 0, /*fsync_writes=*/false);
    ASSERT_EQ(rc2.init(), 0);
    std::string k = SparseReadCache::make_key(Provider::kOneDrive, "c3", "v1");
    ASSERT_TRUE(rc2.has_range(k, kFileSize, 0, kFileSize));
    std::string out(kFileSize, '\0');
    struct iovec iov {
      out.data(), out.size()
    };
    ASSERT_EQ(rc2.read_to_iov(k, kFileSize, 0, &iov, 1),
              static_cast<ssize_t>(kFileSize));
    EXPECT_EQ(out, std::string(kBs, 'C') + std::string(kBs, '3'));
  }

  // H1: Concurrent writers + readers + evictors/invalidators on the same key
  // must NEVER unlink a newly written .sparse file and cause zero-byte reads!
  {
    TempDirGuard h1_tmp("cd_b1_h1_race");
    SparseReadCache rc(h1_tmp.path(), kFileSize * 2, kBs, 0, false);
    ASSERT_EQ(rc.init(), 0);
    const std::string key =
        SparseReadCache::make_key(Provider::kGoogleDrive, "race-id", "v1");
    const std::string fill_b0(kBs, 'R');
    const std::string fill_b1(kBs, 'S');
    std::atomic<bool> stop{false};
    std::atomic<int> corrupt_reads{0};

    std::vector<std::thread> threads;
    for (int t = 0; t < 2; ++t) {
      threads.emplace_back([&]() {
        while (!stop.load(std::memory_order_relaxed)) {
          rc.write_aligned_blocks(key, "race-id", kFileSize, 0, fill_b0.data(),
                                  fill_b0.size());
          rc.write_aligned_blocks(key, "race-id", kFileSize, kBs,
                                  fill_b1.data(), fill_b1.size());
        }
      });
    }
    threads.emplace_back([&]() {
      for (int i = 0; i < 150; ++i) {
        if ((i % 3) == 0) {
          rc.invalidate_item("race-id");
        } else if ((i % 3) == 1) {
          rc.evict_expired(1, static_cast<uint64_t>(::time(nullptr)) + 10);
        } else {
          rc.clear();
        }
        std::this_thread::sleep_for(std::chrono::microseconds(200));
      }
      stop.store(true, std::memory_order_relaxed);
    });
    for (int t = 0; t < 2; ++t) {
      threads.emplace_back([&]() {
        std::string buf(kFileSize, '\0');
        while (!stop.load(std::memory_order_relaxed)) {
          struct iovec iov {
            buf.data(), buf.size()
          };
          ssize_t n = rc.read_to_iov(key, kFileSize, 0, &iov, 1, false);
          if (n == static_cast<ssize_t>(kFileSize)) {
            if (buf.compare(0, kBs, fill_b0) != 0 ||
                buf.compare(kBs, kBs, fill_b1) != 0) {
              corrupt_reads.fetch_add(1, std::memory_order_relaxed);
            }
          }
        }
      });
    }
    for (auto &th : threads) th.join();
    EXPECT_EQ(corrupt_reads.load(), 0);

    // Zero leftover .evict.* tombstones after completion.
    DIR *dp = ::opendir(h1_tmp.path().c_str());
    ASSERT_NE(dp, nullptr);
    int leftover_evict = 0;
    while (struct dirent *de = ::readdir(dp)) {
      if (std::string(de->d_name).find(".evict.") != std::string::npos) {
        leftover_evict++;
      }
    }
    ::closedir(dp);
    EXPECT_EQ(leftover_evict, 0);
  }
}

TEST(CloudDriveCryptTest,
     Batch1C4ResumedUploadReusesPersistedIvAndResetsLegacySession) {
  INIT_PHOTON();
  MockCloudHttpServer server(Provider::kGoogleDrive);
  uint16_t port = server.start();
  ASSERT_GT(port, 0);

  TempDirGuard tmp("cd_b1_c4_crypt");
  CloudDriveConfig cfg;
  cfg.provider = Provider::kGoogleDrive;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "tok";
  cfg.access_token_expiry = static_cast<int64_t>(::time(nullptr)) + 3600;
  cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port) + "/drive/v3";
  cfg.upload_base_url =
      "http://127.0.0.1:" + std::to_string(port) + "/upload/drive/v3";
  cfg.upload_cutoff = 0;  // always resumable session
  cfg.upload_chunk_size = 256 * 1024;
  cfg.crypt_password = "batch1-c4-secret-password";
  cfg.crypt_salt = "batch1-c4-salt";
  cfg.crypt_filename_encryption = "standard";
  cfg.journal_dir = tmp.path() + "/journal";
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto crypt = std::make_shared<CloudDriveCrypt>(
      cfg.crypt_password, cfg.crypt_salt, cfg.crypt_filename_encryption);
  ASSERT_TRUE(crypt->valid());

  // Build 600 KiB deterministic plaintext (> 2 chunks of 256 KiB).
  const size_t kPlainSize = 600 * 1024;
  std::string plain(kPlainSize, '\0');
  for (size_t i = 0; i < kPlainSize; ++i) {
    plain[i] = static_cast<char>((i * 73 + 19) & 0xFF);
  }
  struct iovec piov {
    const_cast<char *>(plain.data()), plain.size()
  };
  IovecUploadSource psrc(&piov, 1);

  // Case A: First attempt fails after chunk 0 commits (simulated via cancel on
  // 1st checkpoint with committed_offset > 0), saving session_url +
  // committed_offset + crypt_header into UploadJournal. Second attempt reloads
  // journal, resumes the remote session with the SAME IV, and decrypts cleanly.
  UploadJournal j1(cfg.journal_dir, Provider::kGoogleDrive);
  ASSERT_EQ(j1.init(), 0);
  UploadJournalEntry je;
  ASSERT_EQ(j1.begin_upload("/enc_resume.bin", "", "root-id", "enc_resume.bin",
                            "", &psrc, &je),
            0);

  {
    auto shared = make_cloud_drive_shared(cfg);
    PhotonTransportOptions topts;
    topts.verify_peer = false;
    auto inner = new_google_drive_api(
        cfg, shared->tokens, std::make_unique<PhotonHttpTransport>(topts),
        shared->provider_shared);
    auto api = new_crypt_cloud_drive_api(std::move(inner), crypt);

    UploadSessionState st1;
    st1.cancel_token = std::make_shared<CancelToken>();
    st1.on_checkpoint = [&](const UploadCheckpoint &cp) {
      j1.update_checkpoint(je.entry_id, cp);
      if (cp.committed_offset > 0) {
        st1.cancel_token->cancel();
      }
    };
    DriveItem out1;
    int r1 = api->upload_new("root-id", "enc_resume.bin", &psrc, &out1, &st1);
    EXPECT_LT(r1, 0);
    EXPECT_FALSE(st1.session_url.empty());
    EXPECT_GT(st1.committed_offset, 0u);
    EXPECT_EQ(st1.crypt_header.size(), CloudDriveCrypt::kHeaderSize * 2);
  }

  // Reload journal (simulating restart) and resume!
  UploadJournal j2(cfg.journal_dir, Provider::kGoogleDrive);
  ASSERT_EQ(j2.init(), 0);
  auto reloaded_entries = j2.list_entries();
  ASSERT_EQ(reloaded_entries.size(), 1u);
  const auto &re = reloaded_entries[0];
  ASSERT_FALSE(re.session_url.empty());
  ASSERT_GT(re.committed_offset, 0u);
  ASSERT_EQ(re.crypt_header.size(), CloudDriveCrypt::kHeaderSize * 2);

  DriveItem final_item;
  {
    auto shared = make_cloud_drive_shared(cfg);
    PhotonTransportOptions topts;
    topts.verify_peer = false;
    auto inner = new_google_drive_api(
        cfg, shared->tokens, std::make_unique<PhotonHttpTransport>(topts),
        shared->provider_shared);
    auto api = new_crypt_cloud_drive_api(std::move(inner), crypt);

    UploadSessionState st2;
    st2.session_url = re.session_url;
    st2.committed_offset = re.committed_offset;
    st2.uploaded_parts = re.uploaded_parts;
    st2.upload_base = re.upload_base;
    st2.crypt_header = re.crypt_header;
    ASSERT_EQ(
        api->upload_new("root-id", "enc_resume.bin", &psrc, &final_item, &st2),
        0);
    EXPECT_EQ(final_item.size, kPlainSize);

    // Download through crypt API and verify 100% plaintext match across the
    // chunk boundary (proving head and resumed tail used the exact same IV).
    std::string decrypted(kPlainSize, '\0');
    struct iovec diov {
      decrypted.data(), decrypted.size()
    };
    IovecSink dsink(&diov, 1);
    ASSERT_EQ(api->download(final_item, 0, kPlainSize, &dsink),
              static_cast<ssize_t>(kPlainSize));
    EXPECT_EQ(decrypted, plain);

    // Case B: Legacy journal entry with session_url + committed_offset > 0
    // but EMPTY crypt_header must reset session to offset 0 instead of splicing
    // a new IV onto old ciphertext!
    UploadSessionState legacy;
    legacy.session_url = re.session_url;
    legacy.committed_offset = re.committed_offset;
    legacy.crypt_header.clear();
    DriveItem legacy_item;
    ASSERT_EQ(api->upload_new("root-id", "enc_legacy.bin", &psrc, &legacy_item,
                              &legacy),
              0);
    std::string dec_legacy(kPlainSize, '\0');
    struct iovec liov {
      dec_legacy.data(), dec_legacy.size()
    };
    IovecSink lsink(&liov, 1);
    ASSERT_EQ(api->download(legacy_item, 0, kPlainSize, &lsink),
              static_cast<ssize_t>(kPlainSize));
    EXPECT_EQ(dec_legacy, plain);
  }
}

TEST(CloudDriveOAuthTest,
     Batch1H3PersistTokensPatchesOnlyTokenFieldsPreservesDiskConfig) {
  INIT_PHOTON();
  TempDirGuard tmp("cd_b1_h3_oauth");
  std::string cfg_path = tmp.path() + "/onedrive.json";

  // Write initial on-disk config WITHOUT "scope", WITH read_cache/journal/
  // admin_socket_path and a custom user key.
  const std::string initial_json =
      "{\n"
      "  \"provider\": \"onedrive\",\n"
      "  \"client_id\": \"cid-h3\",\n"
      "  \"refresh_token\": \"rt-old\",\n"
      "  \"access_token\": \"at-expired\",\n"
      "  \"expiry\": \"2020-01-01T00:00:00Z\",\n"
      "  \"read_cache\": true,\n"
      "  \"journal_dir\": \"/keep/journal\",\n"
      "  \"admin_socket_path\": \"/run/keep.sock\",\n"
      "  \"user_note\": \"initial\"\n"
      "}\n";
  {
    int fd = ::open(cfg_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(::write(fd, initial_json.data(), initial_json.size()),
              static_cast<ssize_t>(initial_json.size()));
    ::close(fd);
  }

  CloudDriveConfig cfg;
  std::string err;
  ASSERT_EQ(load_cloud_drive_config(cfg_path, &cfg, &err), 0) << err;
  EXPECT_FALSE(cfg.scope_explicit);
  EXPECT_FALSE(cfg.scope.empty());  // finalize() filled default OneDrive scope

  // Simulate `ossfs2 link` mutating in-memory config before calling OAuth.
  cfg.read_cache = false;
  cfg.journal_dir.clear();
  cfg.admin_socket_path.clear();
  cfg.async_writeback = false;
  cfg.link_password = "ephemeral-cli-password";

  // Also simulate user editing "user_note" on disk while mounted.
  {
    std::string edited = initial_json;
    size_t pos = edited.find("\"initial\"");
    ASSERT_NE(pos, std::string::npos);
    edited.replace(pos, 9, "\"edited-while-mounted\"");
    int fd = ::open(cfg_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(::write(fd, edited.data(), edited.size()),
              static_cast<ssize_t>(edited.size()));
    ::close(fd);
  }

  FakeHttpTransport fake([](const FakeHttpTransport::RecordedRequest &,
                            HttpResponse &resp) -> int {
    resp.status = 200;
    resp.body =
        "{\"access_token\":\"at-fresh\",\"refresh_token\":\"rt-rotated\","
        "\"expires_in\":3600}";
    return 0;
  });

  OAuthTokenManager mgr(cfg, cfg_path);
  std::string tok;
  uint64_t gen = 0;
  ASSERT_EQ(mgr.get_access_token(&fake, &tok, &gen), 0);
  EXPECT_EQ(tok, "at-fresh");

  // Verify on-disk file: ONLY token fields changed; all disk fields preserved;
  // default scope & CLI link_password NOT leaked onto disk!
  std::string persisted;
  {
    int fd = ::open(cfg_path.c_str(), O_RDONLY);
    ASSERT_GE(fd, 0);
    struct stat st {};
    ASSERT_EQ(::fstat(fd, &st), 0);
    EXPECT_EQ(st.st_mode & 0777, 0600u);
    persisted.resize(static_cast<size_t>(st.st_size));
    ASSERT_EQ(::read(fd, persisted.data(), persisted.size()),
              static_cast<ssize_t>(persisted.size()));
    ::close(fd);
  }
  auto doc = parse_json(persisted);
  ASSERT_TRUE(static_cast<bool>(doc));
  EXPECT_EQ(json_str(doc["access_token"]), "at-fresh");
  EXPECT_EQ(json_str(doc["refresh_token"]), "rt-rotated");
  EXPECT_FALSE(json_str(doc["expiry"]).empty());
  EXPECT_TRUE(json_bool(doc["read_cache"], false));
  EXPECT_EQ(json_str(doc["journal_dir"]), "/keep/journal");
  EXPECT_EQ(json_str(doc["admin_socket_path"]), "/run/keep.sock");
  EXPECT_EQ(json_str(doc["user_note"]), "edited-while-mounted");
  EXPECT_FALSE(static_cast<bool>(doc["scope"]));
  EXPECT_FALSE(static_cast<bool>(doc["link_password"]));

  CloudDriveConfig reloaded;
  ASSERT_EQ(load_cloud_drive_config(cfg_path, &reloaded, &err), 0) << err;
  EXPECT_FALSE(reloaded.scope_explicit);
  EXPECT_TRUE(reloaded.read_cache);
  EXPECT_EQ(reloaded.journal_dir, "/keep/journal");
  EXPECT_EQ(reloaded.admin_socket_path, "/run/keep.sock");
}

TEST(CloudDriveReadCacheTest,
     Batch1H2BypassImmutableFullLinkSurvivesPartialRefillNoZeroLeak) {
  TempDirGuard tmp("cd_b1_h2_full");
  const uint64_t kBs = 4096;
  const uint64_t kSize = 8192;
  SparseReadCache rc(tmp.path(), 64 * 1024, kBs, 0, false);
  ASSERT_EQ(rc.init(), 0);

  const std::string key =
      SparseReadCache::make_key(Provider::kOneDrive, "h2-item", "v1");
  std::string b0(kBs, 'A'), b1(kBs, 'B');
  ASSERT_EQ(rc.write_aligned_blocks(key, "h2-item", kSize, 0, b0.data(), kBs),
            0);
  ASSERT_EQ(rc.write_aligned_blocks(key, "h2-item", kSize, kBs, b1.data(), kBs),
            0);

  std::string full_path1;
  ASSERT_TRUE(rc.get_fully_cached_file_path(key, kSize, &full_path1));
  EXPECT_NE(full_path1.find(".full"), std::string::npos);

  // An already-opened bypass reader keeps reading 100% immutable data even
  // after eviction + new partial refill of the same key.
  int held_fd = ::open(full_path1.c_str(), O_RDONLY | O_NOFOLLOW);
  ASSERT_GE(held_fd, 0);
  DEFER(::close(held_fd));

  // Invalidate and recreate a PARTIAL (block 0 only, block 1 is a hole!) fill
  // of the exact same key: old .full path must be unlinked (ENOENT), NEVER
  // pointing at the newly created holey .sparse file!
  rc.invalidate_item("h2-item");
  ASSERT_EQ(rc.write_aligned_blocks(key, "h2-item", kSize, 0, b0.data(), kBs),
            0);

  int stale_open = ::open(full_path1.c_str(), O_RDONLY | O_NOFOLLOW);
  EXPECT_LT(stale_open, 0);
  EXPECT_EQ(errno, ENOENT);
  if (stale_open >= 0) ::close(stale_open);

  std::string check_empty;
  EXPECT_FALSE(rc.get_fully_cached_file_path(key, kSize, &check_empty));

  // Held fd still reads complete original A+B payload without corruption.
  std::string held_data(kSize, '\0');
  ASSERT_EQ(::pread(held_fd, held_data.data(), kSize, 0),
            static_cast<ssize_t>(kSize));
  EXPECT_EQ(held_data, b0 + b1);

  // Completing the new fill produces a DISTINCT .full path (new instance_id).
  ASSERT_EQ(rc.write_aligned_blocks(key, "h2-item", kSize, kBs, b1.data(), kBs),
            0);
  std::string full_path2;
  ASSERT_TRUE(rc.get_fully_cached_file_path(key, kSize, &full_path2));
  EXPECT_NE(full_path2, full_path1);
  EXPECT_NE(full_path2.find(".full"), std::string::npos);
}

// ============================================================================
// Batch 2 regression tests (H4, M1, M4, H8, M3, M5, M2, M15, M7)
// ============================================================================

TEST(CloudDriveTransportTest, Batch2M5RedactUrlStripsQueryFragmentAndUserinfo) {
  EXPECT_EQ(
      redact_http_url(
          "https://pan.baidu.com/rest/2.0/xpan/file?method=list&access_token=SECRET123#frag"),
      "https://pan.baidu.com/rest/2.0/xpan/file");
  EXPECT_EQ(
      redact_http_url(
          "https://user:s3cr3t@api.example.com:8443/v1/items?sig=xyz&token=abc"),
      "https://***@api.example.com:8443/v1/items");
  EXPECT_EQ(redact_http_url("http://127.0.0.1:8080/plain/path#sec"),
            "http://127.0.0.1:8080/plain/path");
  EXPECT_EQ(redact_http_url("https://[::1]:443/v3/files?key=val"),
            "https://[::1]:443/v3/files");
}

TEST(CloudDriveTransportTest,
     Batch2H8RedirectsStripAuthCookieAndRejectBadSchemes) {
  // Pure helper checks: default port normalization, downgrade mismatch, bad schemes.
  EXPECT_EQ(extract_http_origin("HTTPS://API.Example.com:443/v1?x=1"),
            "https://api.example.com");
  EXPECT_EQ(extract_http_origin("http://api.example.com:80/v1"),
            "http://api.example.com");
  EXPECT_NE(extract_http_origin("https://api.example.com/v1"),
            extract_http_origin("http://api.example.com/v1"));
  EXPECT_EQ(resolve_http_redirect_url("https://a.test/dir/p", "file:///etc/passwd"),
            "");
  EXPECT_EQ(resolve_http_redirect_url("https://a.test/dir/p", "javascript:alert(1)"),
            "");
  EXPECT_EQ(resolve_http_redirect_url("https://a.test/dir/p?tok=1", "next"),
            "https://a.test/dir/next");

  std::vector<HttpHeader> hdrs = {
      {"Authorization", "Bearer top-secret"},
      {"Proxy-Authorization", "Basic c2VjcmV0"},
      {"Cookie", "BDUSS=secret; STOKEN=secret2"},
      {"X-Keep", "still-here"},
  };
  strip_cross_origin_auth_headers(&hdrs);
  ASSERT_EQ(hdrs.size(), 1u);
  EXPECT_EQ(hdrs[0].name, "X-Keep");

  // Live redirect verification on BOTH PhotonHttpTransport and CurlHttpTransport.
  struct RedirectServer {
    int lfd = -1;
    uint16_t port = 0;
    std::atomic<bool> stop{false};
    std::thread th;
    std::mutex mu;
    std::map<std::string, std::string> last_headers;
    std::string last_target;
    std::function<std::string(const std::string &target)> reply_fn;

    void start(std::function<std::string(const std::string &)> fn) {
      reply_fn = std::move(fn);
      lfd = ::socket(AF_INET, SOCK_STREAM, 0);
      ASSERT_GE(lfd, 0);
      int one = 1;
      ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
      sockaddr_in addr{};
      addr.sin_family = AF_INET;
      addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      addr.sin_port = 0;
      ASSERT_EQ(::bind(lfd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)), 0);
      ASSERT_EQ(::listen(lfd, 16), 0);
      socklen_t alen = sizeof(addr);
      ASSERT_EQ(::getsockname(lfd, reinterpret_cast<sockaddr *>(&addr), &alen), 0);
      port = ntohs(addr.sin_port);
      th = std::thread([this]() {
        while (!stop.load(std::memory_order_acquire)) {
          struct timeval tv {0, 50000};
          fd_set rfds;
          FD_ZERO(&rfds);
          FD_SET(lfd, &rfds);
          if (::select(lfd + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;
          int cfd = ::accept(lfd, nullptr, nullptr);
          if (cfd < 0) continue;
          std::string raw;
          char buf[4096];
          while (raw.find("\r\n\r\n") == std::string::npos) {
            ssize_t r = ::recv(cfd, buf, sizeof(buf), 0);
            if (r <= 0) break;
            raw.append(buf, static_cast<size_t>(r));
          }
          size_t hend = raw.find("\r\n\r\n");
          if (hend != std::string::npos) {
            std::string hblk = raw.substr(0, hend);
            size_t eol = hblk.find("\r\n");
            std::string line0 = hblk.substr(0, eol);
            size_t sp1 = line0.find(' ');
            size_t sp2 = (sp1 == std::string::npos)
                             ? std::string::npos
                             : line0.find(' ', sp1 + 1);
            std::string target = (sp1 != std::string::npos &&
                                  sp2 != std::string::npos)
                                     ? line0.substr(sp1 + 1, sp2 - sp1 - 1)
                                     : "";
            std::map<std::string, std::string> parsed;
            size_t p = (eol == std::string::npos) ? hblk.size() : eol + 2;
            while (p < hblk.size()) {
              size_t nl = hblk.find("\r\n", p);
              std::string ln = (nl == std::string::npos)
                                   ? hblk.substr(p)
                                   : hblk.substr(p, nl - p);
              p = (nl == std::string::npos) ? hblk.size() : nl + 2;
              size_t col = ln.find(':');
              if (col != std::string::npos) {
                std::string k = to_lower_ascii(ln.substr(0, col));
                std::string v = ln.substr(col + 1);
                while (!v.empty() && v.front() == ' ') v.erase(v.begin());
                parsed[k] = v;
              }
            }
            {
              std::lock_guard<std::mutex> lk(mu);
              last_target = target;
              last_headers = parsed;
            }
            std::string resp = reply_fn(target);
            (void)::send(cfd, resp.data(), resp.size(), MSG_NOSIGNAL);
          }
          ::close(cfd);
        }
      });
    }
    void shutdown() {
      stop.store(true, std::memory_order_release);
      if (th.joinable()) th.join();
      if (lfd >= 0) {
        ::close(lfd);
        lfd = -1;
      }
    }
    ~RedirectServer() { shutdown(); }
  };

  RedirectServer srv_b;
  srv_b.start([](const std::string &) {
    return std::string(
        "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nfrom-b");
  });
  RedirectServer srv_a;
  srv_a.start([&](const std::string &target) {
    if (target == "/cross") {
      return "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:" +
             std::to_string(srv_b.port) +
             "/dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    }
    if (target == "/same") {
      return std::string(
          "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    if (target == "/badscheme") {
      return std::string(
          "HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    return std::string(
        "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nfrom-a");
  });

  INIT_PHOTON();
  auto run_for_transport = [&](IHttpTransport &tr, const char *label) {
    SCOPED_TRACE(label);
    // 1. Cross-origin (different port): strip Authorization, Proxy-Authorization, Cookie!
    {
      HttpRequest req;
      req.url = "http://127.0.0.1:" + std::to_string(srv_a.port) + "/cross";
      req.follow_redirects = true;
      req.add_header("Authorization", "Bearer secret-auth");
      req.add_header("Proxy-Authorization", "Basic c2Vj");
      req.add_header("Cookie", "BDUSS=secret-cookie");
      req.add_header("X-Keep", "yes");
      HttpResponse resp;
      ASSERT_EQ(tr.send(req, resp), 0);
      EXPECT_EQ(resp.status, 200);
      EXPECT_EQ(resp.body, "from-b");
      std::lock_guard<std::mutex> lk(srv_b.mu);
      EXPECT_EQ(srv_b.last_target, "/dest");
      EXPECT_EQ(srv_b.last_headers.count("authorization"), 0u);
      EXPECT_EQ(srv_b.last_headers.count("proxy-authorization"), 0u);
      EXPECT_EQ(srv_b.last_headers.count("cookie"), 0u);
      EXPECT_EQ(srv_b.last_headers["x-keep"], "yes");
    }
    // 2. Same-origin redirect preserves Authorization & Cookie.
    {
      HttpRequest req;
      req.url = "http://127.0.0.1:" + std::to_string(srv_a.port) + "/same";
      req.follow_redirects = true;
      req.add_header("Authorization", "Bearer same-ok");
      req.add_header("Cookie", "BDUSS=same-ck");
      HttpResponse resp;
      ASSERT_EQ(tr.send(req, resp), 0);
      EXPECT_EQ(resp.status, 200);
      EXPECT_EQ(resp.body, "from-a");
      std::lock_guard<std::mutex> lk(srv_a.mu);
      EXPECT_EQ(srv_a.last_target, "/final");
      EXPECT_EQ(srv_a.last_headers["authorization"], "Bearer same-ok");
      EXPECT_EQ(srv_a.last_headers["cookie"], "BDUSS=same-ck");
    }
    // 3. Disallowed scheme (file://) rejected with -EPROTO.
    {
      HttpRequest req;
      req.url = "http://127.0.0.1:" + std::to_string(srv_a.port) + "/badscheme";
      req.follow_redirects = true;
      HttpResponse resp;
      EXPECT_EQ(tr.send(req, resp), -EPROTO);
    }
  };

  PhotonTransportOptions popts;
  popts.verify_peer = false;
  popts.enable_zero_copy = false;
  popts.timeout_us = 5ULL * 1000 * 1000;
  PhotonHttpTransport photon_tr(popts);
  run_for_transport(photon_tr, "PhotonHttpTransport");

  if (curl_http_transport_supported()) {
    auto curl_tr = new_curl_http_transport(popts, false);
    ASSERT_NE(curl_tr, nullptr);
    run_for_transport(*curl_tr, "CurlHttpTransport");
  }
}

TEST(CloudDriveTransportTest,
     Batch2M1CurlMultiShardBindIpsNotCorrelated) {
  if (!curl_http_transport_supported()) GTEST_SKIP();

  int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(lfd, 0);
  int one = 1;
  ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  ASSERT_EQ(::bind(lfd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)), 0);
  ASSERT_EQ(::listen(lfd, 32), 0);
  socklen_t alen = sizeof(addr);
  ASSERT_EQ(::getsockname(lfd, reinterpret_cast<sockaddr *>(&addr), &alen), 0);
  uint16_t port = ntohs(addr.sin_port);

  std::atomic<bool> stop{false};
  std::mutex mu;
  std::map<std::string, int> peer_counts;
  std::thread srv([&]() {
    while (!stop.load(std::memory_order_acquire)) {
      struct timeval tv {0, 50000};
      fd_set rfds;
      FD_ZERO(&rfds);
      FD_SET(lfd, &rfds);
      if (::select(lfd + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;
      sockaddr_in peer{};
      socklen_t plen = sizeof(peer);
      int cfd = ::accept(lfd, reinterpret_cast<sockaddr *>(&peer), &plen);
      if (cfd < 0) continue;
      char ipbuf[INET_ADDRSTRLEN] = {};
      ::inet_ntop(AF_INET, &peer.sin_addr, ipbuf, sizeof(ipbuf));
      {
        std::lock_guard<std::mutex> lk(mu);
        peer_counts[ipbuf]++;
      }
      char buf[1024];
      (void)::recv(cfd, buf, sizeof(buf), 0);
      const char *reply =
          "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
      (void)::send(cfd, reply, std::strlen(reply), MSG_NOSIGNAL);
      ::close(cfd);
    }
  });
  DEFER({
    stop.store(true, std::memory_order_release);
    if (srv.joinable()) srv.join();
    ::close(lfd);
  });

  INIT_PHOTON();
  PhotonTransportOptions opts;
  opts.verify_peer = false;
  opts.curl_multi_shards = 2;
  opts.bind_ips = {"127.0.0.1", "127.0.0.2"};
  opts.timeout_us = 5ULL * 1000 * 1000;
  auto tr = new_curl_http_transport(opts, false);
  ASSERT_NE(tr, nullptr);

  // Before fix: (shard_idx + bind_rr) % 2 was ALWAYS 0 when shards == 2 and
  // bind_ips.size() == 2, so 127.0.0.2 was never selected!
  for (int i = 0; i < 8; i++) {
    HttpRequest req;
    req.url = "http://127.0.0.1:" + std::to_string(port) + "/ip-" +
              std::to_string(i);
    req.add_header("Connection", "close");
    HttpResponse resp;
    ASSERT_EQ(tr->send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
  }
  std::lock_guard<std::mutex> lk(mu);
  EXPECT_GE(peer_counts["127.0.0.1"], 2);
  EXPECT_GE(peer_counts["127.0.0.2"], 2);
}

TEST(CloudDriveTransportTest,
     Batch2H4CurlPhotonPumpYieldsAndM4FallbackNoBlock) {
  if (!curl_http_transport_supported()) GTEST_SKIP();

  int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(lfd, 0);
  int one = 1;
  ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  ASSERT_EQ(::bind(lfd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)), 0);
  ASSERT_EQ(::listen(lfd, 16), 0);
  socklen_t alen = sizeof(addr);
  ASSERT_EQ(::getsockname(lfd, reinterpret_cast<sockaddr *>(&addr), &alen), 0);
  uint16_t port = ntohs(addr.sin_port);

  std::atomic<bool> stop{false};
  std::thread srv([&]() {
    while (!stop.load(std::memory_order_acquire)) {
      struct timeval tv {0, 50000};
      fd_set rfds;
      FD_ZERO(&rfds);
      FD_SET(lfd, &rfds);
      if (::select(lfd + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;
      int cfd = ::accept(lfd, nullptr, nullptr);
      if (cfd < 0) continue;
      std::thread([cfd]() {
        std::string raw;
        char buf[16384];
        while (raw.find("\r\n\r\n") == std::string::npos) {
          ssize_t r = ::recv(cfd, buf, sizeof(buf), 0);
          if (r <= 0) {
            ::close(cfd);
            return;
          }
          raw.append(buf, static_cast<size_t>(r));
        }
        size_t hend = raw.find("\r\n\r\n");
        std::string hblk = raw.substr(0, hend);
        if (hblk.find("/slow-get") != std::string::npos) {
          // Delay 90ms so M4 sibling Photon coroutine ticks prove non-blocking wait.
          std::this_thread::sleep_for(std::chrono::milliseconds(90));
        } else {
          size_t cl = 0;
          size_t pos = hblk.find("Content-Length:");
          if (pos == std::string::npos) pos = hblk.find("content-length:");
          if (pos != std::string::npos) {
            cl = std::strtoull(hblk.c_str() + pos + 15, nullptr, 10);
          }
          size_t got = raw.size() - (hend + 4);
          while (got < cl) {
            ssize_t r = ::recv(cfd, buf, sizeof(buf), 0);
            if (r <= 0) break;
            got += static_cast<size_t>(r);
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
          }
        }
        const char *reply =
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        (void)::send(cfd, reply, std::strlen(reply), MSG_NOSIGNAL);
        ::close(cfd);
      }).detach();
    }
  });
  DEFER({
    stop.store(true, std::memory_order_release);
    if (srv.joinable()) srv.join();
    ::close(lfd);
  });

  INIT_PHOTON();
  PhotonTransportOptions opts;
  opts.verify_peer = false;
  opts.curl_multi_shards = 1;  // Inline Photon pump on owner vCPU!
  opts.timeout_us = 10ULL * 1000 * 1000;
  auto tr = new_curl_http_transport(opts, false);
  ASSERT_NE(tr, nullptr);

  // H4: During a 512 KiB PUT upload on the inline Photon pump vCPU, a sibling
  // coroutine on the SAME vCPU must keep making progress (never starved by
  // level-triggered EPOLLOUT).
  {
    std::string payload(512 * 1024, 'U');
    struct iovec iov {
      const_cast<char *>(payload.data()), payload.size()
    };
    IovecUploadSource src(&iov, 1);

    std::atomic<bool> done{false};
    std::atomic<int> sibling_ticks{0};
    auto *jh = photon::thread_enable_join(photon::thread_create11([&]() {
      while (!done.load(std::memory_order_acquire)) {
        sibling_ticks.fetch_add(1, std::memory_order_relaxed);
        photon::thread_usleep(2000);
      }
    }));

    HttpRequest req;
    req.method = HttpMethod::kPut;
    req.url = "http://127.0.0.1:" + std::to_string(port) + "/upload";
    req.body_source = &src;
    req.body_size = payload.size();
    HttpResponse resp;
    int r = tr->send(req, resp);
    done.store(true, std::memory_order_release);
    photon::thread_join(jh);
    EXPECT_EQ(r, 0);
    EXPECT_EQ(resp.status, 200);
    EXPECT_GE(sibling_ticks.load(), 3);
  }

  // M4: From a SECOND Photon vCPU (non-owner -> FallbackMulti path), sending a
  // slow GET must wait via photon::wait_for_fd_readable() without blocking
  // sibling coroutines on that second vCPU!
  {
    int req_ret = -1;
    int req_status = 0;
    int vcpu2_ticks = 0;
    std::thread other_vcpu([&]() {
      ASSERT_EQ(photon::init(photon::INIT_EVENT_DEFAULT, photon::INIT_IO_NONE),
                0);
      DEFER(photon::fini());
      std::atomic<bool> done{false};
      std::atomic<int> ticks{0};
      auto *jh = photon::thread_enable_join(photon::thread_create11([&]() {
        while (!done.load(std::memory_order_acquire)) {
          ticks.fetch_add(1, std::memory_order_relaxed);
          photon::thread_usleep(2000);
        }
      }));
      HttpRequest req;
      req.url = "http://127.0.0.1:" + std::to_string(port) + "/slow-get";
      HttpResponse resp;
      req_ret = tr->send(req, resp);
      req_status = resp.status;
      done.store(true, std::memory_order_release);
      photon::thread_join(jh);
      vcpu2_ticks = ticks.load();
    });
    other_vcpu.join();
    EXPECT_EQ(req_ret, 0);
    EXPECT_EQ(req_status, 200);
    // During a 90ms delayed response, a 2ms ticker runs ~40 times when
    // non-blocking, vs <= 2 times if blocked inside 50ms curl_multi_poll!
    EXPECT_GE(vcpu2_ticks, 10);
  }
}

TEST(CloudDriveTransportTest, Batch2M3ZeroCopySendfileHonorsTimeoutAndCancel) {
  TempDirGuard tmp("cd_b2_m3_sf");
  std::string fpath = tmp.path() + "/big.bin";
  const size_t kSize = 8 * 1024 * 1024;
  int ffd = ::open(fpath.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
  ASSERT_GE(ffd, 0);
  DEFER(::close(ffd));
  ASSERT_EQ(::ftruncate(ffd, static_cast<off_t>(kSize)), 0);

  // TCP peer with tiny receive buffer that NEVER drains the body -> TCP zero window!
  int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_GE(lfd, 0);
  int one = 1;
  ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  int small_rcv = 8192;
  ::setsockopt(lfd, SOL_SOCKET, SO_RCVBUF, &small_rcv, sizeof(small_rcv));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  ASSERT_EQ(::bind(lfd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)), 0);
  ASSERT_EQ(::listen(lfd, 8), 0);
  socklen_t alen = sizeof(addr);
  ASSERT_EQ(::getsockname(lfd, reinterpret_cast<sockaddr *>(&addr), &alen), 0);
  uint16_t port = ntohs(addr.sin_port);

  std::atomic<bool> stop{false};
  std::vector<int> accepted;
  std::mutex acc_mu;
  std::thread srv([&]() {
    while (!stop.load(std::memory_order_acquire)) {
      struct timeval tv {0, 30000};
      fd_set rfds;
      FD_ZERO(&rfds);
      FD_SET(lfd, &rfds);
      if (::select(lfd + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;
      int cfd = ::accept(lfd, nullptr, nullptr);
      if (cfd >= 0) {
        std::lock_guard<std::mutex> lk(acc_mu);
        accepted.push_back(cfd);
      }
    }
  });
  DEFER({
    stop.store(true, std::memory_order_release);
    if (srv.joinable()) srv.join();
    {
      std::lock_guard<std::mutex> lk(acc_mu);
      for (int fd : accepted) ::close(fd);
    }
    ::close(lfd);
  });

  INIT_PHOTON();
  PhotonTransportOptions opts;
  opts.verify_peer = false;
  opts.enable_zero_copy = true;
  opts.sock_sndbuf = 16384;
  opts.timeout_us = 2ULL * 1000 * 1000;
  PhotonHttpTransport tr(opts);

  FdUploadSource src(ffd, 0, kSize);

  // Subcase A: Timeout enforced even on zero-window peer (before fix: hung forever!).
  {
    HttpRequest req;
    req.method = HttpMethod::kPut;
    req.url = "http://127.0.0.1:" + std::to_string(port) + "/stall-timeout";
    req.body_source = &src;
    req.body_size = kSize;
    req.timeout_us = 250'000;  // 250 ms
    HttpResponse resp;
    auto t0 = std::chrono::steady_clock::now();
    int r = tr.send(req, resp);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::steady_clock::now() - t0)
                  .count();
    EXPECT_EQ(r, -ETIMEDOUT);
    EXPECT_LT(ms, 2500);
  }

  // Subcase B: Cooperative CancelToken aborts mid-sendfile within <= 50ms slice!
  {
    auto cancel = std::make_shared<CancelToken>();
    std::thread canceller([cancel]() {
      std::this_thread::sleep_for(std::chrono::milliseconds(120));
      cancel->cancel();
    });
    DEFER(if (canceller.joinable()) canceller.join());

    HttpRequest req;
    req.method = HttpMethod::kPut;
    req.url = "http://127.0.0.1:" + std::to_string(port) + "/stall-cancel";
    req.body_source = &src;
    req.body_size = kSize;
    req.timeout_us = 10ULL * 1000 * 1000;
    req.cancel_token = cancel;
    HttpResponse resp;
    auto t0 = std::chrono::steady_clock::now();
    int r = tr.send(req, resp);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::steady_clock::now() - t0)
                  .count();
    EXPECT_EQ(r, -ECANCELED);
    EXPECT_LT(ms, 2000);
  }
}

TEST(CloudDriveTransportTest,
     Batch2M2AndM15TlsSessionPoolNoCrossHostPoisonOrUaf) {
  TempDirGuard tmp("cd_b2_m2_tls");
  std::string ca_pem, leaf_cert, leaf_key;
  ASSERT_TRUE(
      generate_test_ca_and_leaf("DNS:host-a.test", &ca_pem, &leaf_cert, &leaf_key));
  std::string ca_path = tmp.path() + "/ca.pem";
  {
    std::ofstream ofs(ca_path);
    ofs << ca_pem;
  }

  INIT_PHOTON();
  auto *srv_tls = photon::net::new_tls_context(leaf_cert.c_str(),
                                               leaf_key.c_str(), nullptr);
  ASSERT_NE(srv_tls, nullptr);
  DEFER(delete srv_tls);

  auto *raw_tcp = photon::net::new_tcp_socket_server();
  ASSERT_NE(raw_tcp, nullptr);
  auto *tls_srv = photon::net::new_tls_server(srv_tls, raw_tcp, true);
  ASSERT_NE(tls_srv, nullptr);
  DEFER(delete tls_srv);
  ASSERT_EQ(tls_srv->bind_v4localhost(0), 0);
  ASSERT_EQ(tls_srv->listen(), 0);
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

  auto dial_verified_host_a = [&](photon::net::TLSContext *cli_ctx)
      -> photon::net::ISocketStream * {
    auto *tcp_cli = photon::net::new_tcp_socket_client();
    auto *raw = tcp_cli->connect(
        photon::net::EndPoint(photon::net::IPAddr("127.0.0.1"), port));
    delete tcp_cli;
    if (!raw) return nullptr;
    auto *ts = photon::net::new_tls_stream(
        cli_ctx, raw, photon::net::SecurityRole::Client, true);
    if (!ts) {
      delete raw;
      return nullptr;
    }
    photon::net::tls_stream_set_hostname(ts, "host-a.test");
    const char *req =
        "GET / HTTP/1.1\r\nHost: host-a.test\r\nConnection: keep-alive\r\n\r\n";
    if (ts->write(req, std::strlen(req)) !=
        static_cast<ssize_t>(std::strlen(req))) {
      delete ts;
      return nullptr;
    }
    char rbuf[512] = {};
    ssize_t rn = ts->recv(rbuf, sizeof(rbuf) - 1);
    if (rn <= 0 || std::strstr(rbuf, "200") == nullptr) {
      delete ts;
      return nullptr;
    }
    return ts;
  };

  // M2: Once a TLSSocketStream has completed handshake for host-a.test,
  // calling tls_stream_set_hostname for mismatched host-b.test must NOT poison
  // peer_key and must close the socket so it cannot be reused across tenants.
  {
    auto *cli_ctx = photon::net::new_tls_context(nullptr, nullptr, nullptr,
                                                 photon::net::TLSVersion::SSL23);
    ASSERT_NE(cli_ctx, nullptr);
    DEFER(delete cli_ctx);
    cli_ctx->set_verify_mode(photon::net::VerifyMode::PEER);
    ASSERT_EQ(cli_ctx->set_ca_file(ca_path.c_str()), 0);

    auto *ts1 = dial_verified_host_a(cli_ctx);
    ASSERT_NE(ts1, nullptr);
    DEFER(delete ts1);
    // Same host (case-insensitive) stays alive and usable.
    photon::net::tls_stream_set_hostname(ts1, "HOST-A.TEST");
    const char *req2 =
        "GET /2 HTTP/1.1\r\nHost: host-a.test\r\nConnection: keep-alive\r\n\r\n";
    EXPECT_EQ(ts1->write(req2, std::strlen(req2)),
              static_cast<ssize_t>(std::strlen(req2)));
    char rbuf2[512] = {};
    EXPECT_GT(ts1->recv(rbuf2, sizeof(rbuf2) - 1), 0);

    // Mismatched host on pooled socket closes the stream cleanly!
    photon::net::tls_stream_set_hostname(ts1, "host-b.test");
    EXPECT_LT(ts1->write(req2, std::strlen(req2)), 0);
  }

  // M15: Destroying TLSContext while TLSSocketStream is still alive must NOT
  // cause heap-use-after-free on subsequent I/O or stream destruction!
  {
    auto *ephemeral_ctx = photon::net::new_tls_context(
        nullptr, nullptr, nullptr, photon::net::TLSVersion::SSL23);
    ASSERT_NE(ephemeral_ctx, nullptr);
    ephemeral_ctx->set_verify_mode(photon::net::VerifyMode::PEER);
    ASSERT_EQ(ephemeral_ctx->set_ca_file(ca_path.c_str()), 0);

    auto *ts = dial_verified_host_a(ephemeral_ctx);
    ASSERT_NE(ts, nullptr);
    delete ephemeral_ctx;  // Freed BEFORE ts!
    const char *req3 =
        "GET /3 HTTP/1.1\r\nHost: host-a.test\r\nConnection: close\r\n\r\n";
    EXPECT_EQ(ts->write(req3, std::strlen(req3)),
              static_cast<ssize_t>(std::strlen(req3)));
    char rbuf3[512] = {};
    EXPECT_GT(ts->recv(rbuf3, sizeof(rbuf3) - 1), 0);
    delete ts;
  }

  // M15 via PhotonHttpTransport: destroying transport #1 and creating #2 on the
  // same vCPU keeps cached TLSContext valid for Photon's thread_local PooledDialer.
  {
    std::string ca_ip_pem, leaf_ip_cert, leaf_ip_key;
    ASSERT_TRUE(generate_test_ca_and_leaf("IP:127.0.0.1", &ca_ip_pem,
                                          &leaf_ip_cert, &leaf_ip_key));
    std::string ca_ip_path = tmp.path() + "/ca_ip.pem";
    {
      std::ofstream ofs(ca_ip_path);
      ofs << ca_ip_pem;
    }
    PhotonTransportOptions topts;
    topts.verify_peer = true;
    topts.ca_file = ca_ip_path;
    topts.timeout_us = 3ULL * 1000 * 1000;
    {
      PhotonHttpTransport t1(topts);
    }
    {
      PhotonHttpTransport t2(topts);
    }
  }
}

TEST(CloudDriveOAuthTest,
     Batch2M7LockContentionRefusesLocklessRefreshAndRetriesPersist) {
  TempDirGuard tmp("cd_b2_m7_lock");
  std::string cfg_dir = tmp.path() + "/cfgdir";
  ASSERT_EQ(::mkdir(cfg_dir.c_str(), 0700), 0);
  std::string cfg_path = cfg_dir + "/baidu.json";
  std::string lock_path = cfg_path + ".lock";

  const std::string init_json = R"({
  "provider": "baidu",
  "client_id": "cid",
  "client_secret": "csec",
  "refresh_token": "rt-old",
  "access_token": "at-expired",
  "expiry": "2020-01-01T00:00:00Z"
}
)";
  {
    std::ofstream ofs(cfg_path);
    ofs << init_json;
  }

  CloudDriveConfig cfg;
  std::string err;
  ASSERT_EQ(load_cloud_drive_config(cfg_path, &cfg, &err), 0) << err;

  // Subcase A: Contended .lock held by another process -> refuse lockless
  // refresh (protect Baidu single-use refresh_token!) and return -EAGAIN.
  {
    int holder_fd = ::open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    ASSERT_GE(holder_fd, 0);
    ASSERT_EQ(::flock(holder_fd, LOCK_EX | LOCK_NB), 0);
    DEFER({
      ::flock(holder_fd, LOCK_UN);
      ::close(holder_fd);
    });

    int http_calls = 0;
    FakeHttpTransport fake([&](const FakeHttpTransport::RecordedRequest &,
                               HttpResponse &resp) -> int {
      http_calls++;
      resp.status = 200;
      resp.body = R"({"access_token":"at-bad","refresh_token":"rt-bad","expires_in":3600})";
      return 0;
    });
    OAuthTokenManager mgr(cfg, cfg_path);
    mgr.set_lock_wait_timeout_us(60'000);
    std::string tok;
    uint64_t gen = 0;
    EXPECT_EQ(mgr.get_access_token(&fake, &tok, &gen), -EAGAIN);
    EXPECT_EQ(http_calls, 0);

    // Subcase C: While lock is still held, peer writes a fresh valid token to
    // disk -> last-chance adoption succeeds with 0 HTTP calls!
    std::string fresh_json = R"({
  "provider": "baidu",
  "client_id": "cid",
  "client_secret": "csec",
  "refresh_token": "rt-peer",
  "access_token": "at-from-peer",
  "expiry": "2099-01-01T00:00:00Z"
}
)";
    {
      std::ofstream ofs(cfg_path, std::ios::trunc);
      ofs << fresh_json;
    }
    EXPECT_EQ(mgr.get_access_token(&fake, &tok, &gen), 0);
    EXPECT_EQ(tok, "at-from-peer");
    EXPECT_EQ(http_calls, 0);
  }

  // Restore expired config for Subcase B & D.
  {
    std::ofstream ofs(cfg_path, std::ios::trunc);
    ofs << init_json;
  }

  // Subcase B: Symlink at .lock path -> fail closed with -ELOOP and 0 HTTP calls.
  {
    ::unlink(lock_path.c_str());
    ASSERT_EQ(::symlink("/tmp/nonexistent-target-m7", lock_path.c_str()), 0);
    DEFER(::unlink(lock_path.c_str()));

    int http_calls = 0;
    FakeHttpTransport fake([&](const FakeHttpTransport::RecordedRequest &,
                               HttpResponse &resp) -> int {
      http_calls++;
      resp.status = 200;
      resp.body = R"({"access_token":"at-x","refresh_token":"rt-x","expires_in":3600})";
      return 0;
    });
    OAuthTokenManager mgr(cfg, cfg_path);
    mgr.set_lock_wait_timeout_us(60'000);
    std::string tok;
    uint64_t gen = 0;
    EXPECT_EQ(mgr.get_access_token(&fake, &tok, &gen), -ELOOP);
    EXPECT_EQ(http_calls, 0);
  }

  // Subcase D: Transient persist_tokens failure keeps rotated refresh_token in
  // memory and opportunistically persists it on the next call once disk recovers.
  {
    std::string moved_dir = tmp.path() + "/cfgdir_moved";
    int http_calls = 0;
    FakeHttpTransport fake([&](const FakeHttpTransport::RecordedRequest &,
                               HttpResponse &resp) -> int {
      http_calls++;
      // Simulate transient directory unavailability during persist_tokens
      // (works identically under root and non-root).
      EXPECT_EQ(::rename(cfg_dir.c_str(), moved_dir.c_str()), 0);
      resp.status = 200;
      resp.body =
          R"({"access_token":"at-rotated","refresh_token":"rt-rotated","expires_in":3600})";
      return 0;
    });

    OAuthTokenManager mgr(cfg, cfg_path);
    std::string tok;
    uint64_t gen = 0;
    ASSERT_EQ(mgr.get_access_token(&fake, &tok, &gen), 0);
    EXPECT_EQ(tok, "at-rotated");
    EXPECT_EQ(http_calls, 1);

    // Restore directory; on-disk file still holds old tokens until next call.
    ASSERT_EQ(::rename(moved_dir.c_str(), cfg_dir.c_str()), 0);
    CloudDriveConfig before_retry;
    ASSERT_EQ(load_cloud_drive_config(cfg_path, &before_retry, &err), 0);
    EXPECT_EQ(before_retry.refresh_token, "rt-old");

    // Next get_access_token hits memory cache (0 HTTP calls) AND flushes
    // pending_persist_ to disk so rotated refresh_token is durably saved!
    std::string tok2;
    uint64_t gen2 = 0;
    ASSERT_EQ(mgr.get_access_token(&fake, &tok2, &gen2), 0);
    EXPECT_EQ(tok2, "at-rotated");
    EXPECT_EQ(http_calls, 1);

    CloudDriveConfig after_retry;
    ASSERT_EQ(load_cloud_drive_config(cfg_path, &after_retry, &err), 0);
    EXPECT_EQ(after_retry.refresh_token, "rt-rotated");
    EXPECT_EQ(after_retry.access_token, "at-rotated");
  }
}

TEST(CloudDriveApiTest, Batch3_M11_IdCacheEraseAndGenerationGuard) {
  IdPathCache cache(60ULL * 1000 * 1000, 60ULL * 1000 * 1000, 1024, false,
                    false, 30ULL * 1000 * 1000);
  cache.put("/", {"root-id", "root", "", true, 0, {}, "v0"});
  cache.put("/dir", {"dir-id", "dir", "root-id", true, 0, {}, "v0"});
  DriveItem a{"id-a", "a.txt", "dir-id", false, 10, {}, "v1"};
  DriveItem b{"id-b", "b.txt", "dir-id", false, 20, {}, "v1"};
  ASSERT_TRUE(cache.sync_dir_children("/dir", {a, b}));

  DriveItem got;
  EXPECT_EQ(cache.lookup("/dir/a.txt", &got), IdPathCache::LookupStatus::kHit);
  EXPECT_EQ(cache.lookup("/dir/absent.txt", &got),
            IdPathCache::LookupStatus::kNegative);

  // 1. erase("/dir/a.txt") MUST drop "/dir" from complete_dirs_ so a forced
  //    refresh sees kMiss (NOT spurious kNegative / -ENOENT).
  cache.erase("/dir/a.txt");
  EXPECT_EQ(cache.lookup("/dir/a.txt", &got), IdPathCache::LookupStatus::kMiss);
  EXPECT_EQ(cache.lookup("/dir/absent.txt", &got),
            IdPathCache::LookupStatus::kMiss);

  // 2. Generation guard prevents stale in-flight list/lookup results from
  //    pruning or overwriting a concurrently created file!
  const uint64_t list_start_gen = cache.dir_generation("/dir");
  DriveItem created{"id-new", "new.txt", "dir-id", false, 128, {}, "v-new"};
  cache.put("/dir/new.txt", created);  // bumps /dir generation
  EXPECT_GT(cache.dir_generation("/dir"), list_start_gen);

  // Stale sync_dir_children (missing new.txt) is rejected!
  EXPECT_FALSE(
      cache.sync_dir_children("/dir", {a, b}, list_start_gen, /*check_gen=*/true));
  ASSERT_EQ(cache.lookup("/dir/new.txt", &got),
            IdPathCache::LookupStatus::kHit);
  EXPECT_EQ(got.id, "id-new");
  EXPECT_EQ(got.size, 128u);

  // Stale negative lookup result is also rejected!
  EXPECT_FALSE(
      cache.put_negative("/dir/new.txt", list_start_gen, /*check_gen=*/true));
  ASSERT_EQ(cache.lookup("/dir/new.txt", &got),
            IdPathCache::LookupStatus::kHit);
  EXPECT_EQ(got.id, "id-new");

  // Stale paginated put_if_gen does NOT overwrite concurrent write!
  DriveItem stale_ver{"id-old", "new.txt", "dir-id", false, 1, {}, "v-old"};
  EXPECT_FALSE(cache.put_if_gen("/dir/new.txt", stale_ver, list_start_gen));
  ASSERT_EQ(cache.lookup("/dir/new.txt", &got),
            IdPathCache::LookupStatus::kHit);
  EXPECT_EQ(got.version, "v-new");

  // Fresh generation sync commits normally.
  const uint64_t fresh_gen = cache.dir_generation("/dir");
  EXPECT_TRUE(cache.sync_dir_children("/dir", {a, b, created}, fresh_gen,
                                      /*check_gen=*/true));
  EXPECT_EQ(cache.lookup("/dir/new.txt", &got),
            IdPathCache::LookupStatus::kHit);
}

TEST(CloudDriveApiTest, Batch3_M12_M13_StatelessReaddirPaginationAndInvalidation) {
  TempDirGuard staging("cd_b3_m12_m13");
  CloudDriveConfig cfg;
  cfg.provider = Provider::kOneDrive;
  cfg.client_id = "cid";
  cfg.drive_id = "drv-1";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.dir_cache_ttl_sec = 0;  // force every backend list_dir to hit API
  cfg.file_cache_ttl_sec = 0;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  auto shared = make_cloud_drive_shared(cfg, "", staging.path());
  shared->id_cache->put("/", {"root-id", "root", "", true, 0, {}, ""});

  std::mutex list_mu;
  std::atomic<int> api_list_calls{0};
  int file_count = 120;

  auto make_items_json = [&](int n) -> std::string {
    std::string body = R"({"value":[)";
    for (int i = 0; i < n; ++i) {
      if (i > 0) body += ",";
      char buf[256];
      snprintf(buf, sizeof(buf),
               R"({"id":"f-%03d","name":"item_%03d.bin","size":64,"file":{},"cTag":"v1","lastModifiedDateTime":"2026-01-01T00:00:00Z"})",
               i, i);
      body += buf;
    }
    body += "]}";
    return body;
  };

  auto bg_env = std::make_unique<BGVCpuObjStoreEnv>();
  auto *executor = new photon::Executor(OSSFS_EVENT_ENGINE,
                                        photon::INIT_IO_NONE, {},
                                        EXECUTOR_QUEUE_OPTION);
  IObjStore *store = executor->perform([&]() -> IObjStore * {
    auto tr = std::make_unique<FakeHttpTransport>(
        [&](const FakeHttpTransport::RecordedRequest &req,
            HttpResponse &resp) -> int {
          if (req.url.find("/children") != std::string::npos) {
            api_list_calls.fetch_add(1, std::memory_order_relaxed);
            std::lock_guard<std::mutex> lk(list_mu);
            resp.status = 200;
            resp.body = make_items_json(file_count);
            return 0;
          }
          if (req.url.find("/root") != std::string::npos) {
            resp.status = 200;
            resp.body = R"({"id":"root-id","name":"root","folder":{}})";
            return 0;
          }
          resp.status = 404;
          return 0;
        });
    auto api = new_onedrive_api(cfg, shared->tokens, std::move(tr),
                                shared->download_urls, shared->provider_shared);
    return new CloudDriveStore(shared, std::move(api), ObjStoreOptions{});
  });
  bg_env->add_obj_store_env(executor, store);

  OssFsOptions fs_opts;
  fs_opts.storage_backend = IObjStore::StorageBackend::kCloudDrive;
  fs_opts.attr_timeout = 60;
  fs_opts.enable_admin_server = false;
  fs_opts.prefetch_concurrency = 0;
  BackgroundVCpuEnv bg{};
  bg.bg_obj_store_env = bg_env.get();
  auto fs = std::make_unique<OssFs>(fs_opts, bg);
  ASSERT_EQ(fs->init(), 0);

  struct PageCtx {
    size_t max_entries = 15;
    size_t page_entries = 0;
    off_t last_off = 0;
    std::vector<std::string> names;
  };
  auto filler = [](void *ctx, uint64_t /*nodeid*/, const char *name,
                   const struct stat * /*st*/, off_t off) -> int {
    auto *pc = static_cast<PageCtx *>(ctx);
    if (pc->page_entries >= pc->max_entries) return -ENOSPC;
    pc->page_entries++;
    pc->last_off = off;
    if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
      pc->names.emplace_back(name);
    }
    return 0;
  };

  // M13: Multi-page stateless readdir (dh == nullptr, 120 files across ~9
  // pages of 15 entries, switching plus=1 -> plus=0 after page 1 just like
  // Linux FUSE_CAP_READDIRPLUS_AUTO) MUST hit backend list_children ONLY ONCE!
  PageCtx pctx;
  pctx.max_entries = 15;
  off_t cur_off = 0;
  int pages = 0;
  while (true) {
    pctx.page_entries = 0;
    const bool use_plus = (pages == 0);
    int r = fs->readdir(kMountPointNodeId, cur_off, /*dh=*/nullptr, filler,
                        &pctx, nullptr, /*readdirplus=*/use_plus, nullptr);
    ASSERT_TRUE(r == 0 || r == -ENOSPC) << "r=" << r;
    pages++;
    if (r == 0) break;
    ASSERT_GT(pctx.last_off, cur_off);
    cur_off = pctx.last_off;
    ASSERT_LT(pages, 32);
  }
  EXPECT_GE(pages, 8);
  EXPECT_EQ(pctx.names.size(), 120u);
  EXPECT_EQ(api_list_calls.load(), 1);  // O(1) listing instead of O(pages)!
  EXPECT_EQ(fs->stashed_stateless_dir_handle_count(), 0u);

  // Subsequent EOF probe at off = 122 hits stateless_eof fast path (0 RPCs).
  PageCtx eof_ctx;
  ASSERT_EQ(fs->readdir(kMountPointNodeId, 122, nullptr, filler, &eof_ctx,
                        nullptr, true, nullptr),
            0);
  EXPECT_TRUE(eof_ctx.names.empty());
  EXPECT_EQ(api_list_calls.load(), 1);

  // M12: Start a partial listing (stashes handle), then simulate a remote file
  // addition + invalidate_cloud_drive_paths({"/item_120.bin"}).
  // Invalidation MUST evict the stashed handle AND reset stateless_eof_off on
  // root '/' so the new entry is immediately visible!
  PageCtx partial_ctx;
  partial_ctx.max_entries = 10;
  ASSERT_EQ(fs->readdir(kMountPointNodeId, 0, nullptr, filler, &partial_ctx,
                        nullptr, true, nullptr),
            -ENOSPC);
  EXPECT_EQ(fs->stashed_stateless_dir_handle_count(), 1u);
  EXPECT_EQ(api_list_calls.load(), 2);

  {
    std::lock_guard<std::mutex> lk(list_mu);
    file_count = 121;
  }
  fs->invalidate_cloud_drive_paths({"/item_120.bin"});
  EXPECT_EQ(fs->stashed_stateless_dir_handle_count(), 0u);

  // EOF offset 122 must NO LONGER short-circuit to empty; full listing sees 121!
  PageCtx fresh_ctx;
  fresh_ctx.max_entries = 256;
  ASSERT_EQ(fs->readdir(kMountPointNodeId, 0, nullptr, filler, &fresh_ctx,
                        nullptr, true, nullptr),
            0);
  EXPECT_EQ(fresh_ctx.names.size(), 121u);
  EXPECT_EQ(api_list_calls.load(), 3);

  fs.reset();
  bg_env.reset();
}

TEST(CloudDriveApiTest, Batch3_M14_SmallFilePrefetchAsyncAndWarmNoRescan) {
  TempDirGuard rc_dir("cd_b3_m14_rc");
  CloudDriveConfig cfg;
  cfg.provider = Provider::kBaidu;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.download_api = "official";
  cfg.read_cache = true;
  cfg.read_cache_dir = rc_dir.path() + "/rc";
  cfg.read_cache_max_bytes = 16ULL * 1024 * 1024;
  cfg.read_cache_block_size = 64ULL * 1024;
  cfg.read_cache_read_ahead = 0;
  cfg.journal_dir = rc_dir.path() + "/journal";
  cfg.small_file_prefetch = true;
  cfg.small_file_prefetch_max_size = 256ULL * 1024;
  cfg.small_file_prefetch_count = 6;
  cfg.small_file_prefetch_concurrency = 2;
  std::string err;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;

  // Part 1: Warm directory sequential scan must advance sf_next_trigger_name
  // even when tasks->empty(), avoiding O(N) redundant sort/cache-probe waves!
  {
    auto shared = make_cloud_drive_shared(cfg);
    ASSERT_NE(shared->read_cache, nullptr);
    constexpr int kWarmFiles = 40;
    constexpr size_t kSz = 1024;
    std::vector<DriveItem> children;
    for (int i = 0; i < kWarmFiles; ++i) {
      char nb[32];
      snprintf(nb, sizeof(nb), "w_%03d.bin", i);
      DriveItem di;
      di.id = std::string("/warm/") + std::string(nb);
      di.name = nb;
      di.is_dir = false;
      di.size = kSz;
      di.fs_id = 1000 + static_cast<uint64_t>(i);
      di.version = "v1";
      children.push_back(di);
      std::string rc_key = SparseReadCache::make_key(
          Provider::kBaidu, di.effective_id(), di.version);
      std::string payload(kSz, static_cast<char>('a' + (i % 26)));
      ASSERT_EQ(shared->read_cache->write_aligned_blocks(
                    rc_key, di.effective_id(), kSz, 0, payload.data(),
                    payload.size()),
                0);
    }
    shared->id_cache->put("/warm", {"/warm", "warm", "", true, 0, {}, "1"});
    shared->id_cache->sync_dir_children("/warm", children);

    auto tr = std::make_unique<FakeHttpTransport>(
        [](const FakeHttpTransport::RecordedRequest &, HttpResponse &resp) {
          resp.status = 500;  // warm cache -> zero network calls expected
          return 0;
        });
    auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(tr),
                                   shared->download_urls,
                                   shared->provider_shared);
    CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

    for (int i = 0; i < kWarmFiles; ++i) {
      char pbuf[64];
      snprintf(pbuf, sizeof(pbuf), "/warm/w_%03d.bin", i);
      std::string out(kSz, '\0');
      struct iovec iov {
        out.data(), out.size()
      };
      ASSERT_EQ(store.get_object_range(pbuf, &iov, 1, 0),
                static_cast<ssize_t>(kSz));
    }
    // Without advancing sf_next_trigger_name on empty waves, all 39 reads
    // after streak=2 would run discovery; with the fix, <= 10 waves run.
    EXPECT_GE(shared->sf_discovery_runs.load(), 1u);
    EXPECT_LE(shared->sf_discovery_runs.load(), 10u);
  }

  // Part 2: Under Photon (production FUSE worker), discovery & Baidu's
  // prefetch_download_urls RPC run asynchronously so foreground read does NOT
  // block on the slow batch RPC!
  {
    TempDirGuard rc_dir2("cd_b3_m14_async_rc");
    cfg.read_cache_dir = rc_dir2.path();
    auto shared = make_cloud_drive_shared(cfg);
    ASSERT_NE(shared->read_cache, nullptr);

    constexpr int kFiles = 8;
    constexpr size_t kSz = 1024;
    std::vector<DriveItem> children;
    for (int i = 0; i < kFiles; ++i) {
      char nb[32];
      snprintf(nb, sizeof(nb), "p_%02d.bin", i);
      DriveItem di;
      di.id = std::string("/async/") + std::string(nb);
      di.name = nb;
      di.is_dir = false;
      di.size = kSz;
      di.fs_id = 5000 + static_cast<uint64_t>(i);
      di.version = "v1";
      children.push_back(di);
    }
    shared->id_cache->put("/async", {"/async", "async", "", true, 0, {}, "1"});
    shared->id_cache->sync_dir_children("/async", children);

    std::atomic<int> filemetas_calls{0};
    std::atomic<int> batch_filemetas_calls{0};
    std::atomic<int> dl_calls{0};

    std::thread photon_th([&]() {
      photon::init(OSSFS_EVENT_ENGINE, photon::INIT_IO_NONE);
      DEFER(photon::fini());

      auto tr = std::make_unique<FakeHttpTransport>(
          [&](const FakeHttpTransport::RecordedRequest &req,
              HttpResponse &resp) -> int {
            if (req.url.find("method=filemetas") != std::string::npos) {
              filemetas_calls.fetch_add(1, std::memory_order_relaxed);
              // Batch prefetch_download_urls requests multiple fsids (comma).
              bool is_batch = (req.url.find("%2C") != std::string::npos ||
                               req.url.find(',') != std::string::npos);
              if (is_batch) {
                batch_filemetas_calls.fetch_add(1, std::memory_order_relaxed);
                photon::thread_usleep(180000);  // 180ms slow batch RPC
              }
              std::string list_json = R"({"errno":0,"list":[)";
              bool first = true;
              for (int i = 0; i < kFiles; ++i) {
                std::string fsid_s = std::to_string(5000 + i);
                if (req.url.find(fsid_s) == std::string::npos) continue;
                if (!first) list_json += ",";
                first = false;
                char eb[256];
                snprintf(eb, sizeof(eb),
                         R"({"fs_id":%llu,"dlink":"https://d.pcs.baidu.com/file/d%d"})",
                         static_cast<unsigned long long>(5000 + i), i);
                list_json += eb;
              }
              list_json += "]}";
              resp.status = 200;
              resp.body = std::move(list_json);
              return 0;
            }
            if (req.url.find("d.pcs.baidu.com/file/d") != std::string::npos) {
              resp.status = 302;
              resp.headers.push_back(
                  {"Location", "https://cdn.pcs.baidu.com/raw/blob"});
              return 0;
            }
            if (req.url.find("cdn.pcs.baidu.com/raw/blob") !=
                std::string::npos) {
              dl_calls.fetch_add(1, std::memory_order_relaxed);
              resp.status = 206;
              resp.body.assign(kSz, 'Z');
              return 0;
            }
            resp.status = 404;
            return 0;
          });
      auto api = new_baidu_drive_api(cfg, shared->tokens, std::move(tr),
                                     shared->download_urls,
                                     shared->provider_shared);
      CloudDriveStore store(shared, std::move(api), ObjStoreOptions{});

      std::string out(kSz, '\0');
      struct iovec iov {
        out.data(), out.size()
      };
      // Read 0 (streak=1): cold read.
      ASSERT_EQ(store.get_object_range("/async/p_00.bin", &iov, 1, 0),
                static_cast<ssize_t>(kSz));
      // Read 1 (streak=2): triggers async discovery + 180ms Baidu batch
      // filemetas RPC in background; foreground read MUST return fast (<80ms)!
      auto t0 = std::chrono::steady_clock::now();
      ASSERT_EQ(store.get_object_range("/async/p_01.bin", &iov, 1, 0),
                static_cast<ssize_t>(kSz));
      auto fg_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::steady_clock::now() - t0)
                       .count();
      EXPECT_LT(fg_ms, 80)
          << "Foreground read blocked on async small-file prefetch discovery";

      // Wait while store is alive so the background Photon discovery + worker
      // coroutines finish prefetching p_02..p_07 (before ~CloudDriveStore sets
      // shutting_down_ = true).
      std::string last_key = SparseReadCache::make_key(
          Provider::kBaidu, "/async/p_07.bin", "v1");
      for (int wait_i = 0; wait_i < 100; ++wait_i) {
        if (shared->read_cache->find_missing_ranges(last_key, kSz, 0, kSz)
                .empty()) {
          break;
        }
        photon::thread_usleep(20000);
      }
    });
    photon_th.join();

    EXPECT_GE(batch_filemetas_calls.load(), 1);
    EXPECT_GE(dl_calls.load(), kFiles);
    // Verify background wave actually prefetched p_02..p_07 into read_cache.
    for (int i = 2; i < kFiles; ++i) {
      std::string rc_key = SparseReadCache::make_key(
          Provider::kBaidu,
          "/async/p_0" + std::to_string(i) + ".bin", "v1");
      EXPECT_TRUE(
          shared->read_cache->find_missing_ranges(rc_key, kSz, 0, kSz).empty())
          << "sibling p_0" << i << " not prefetched";
    }
  }
}

// ============================================================================
// Batch 4 Regression Tests:
//   M8 (fast_fingerprint conflict dedup), M9 (preserve kConflict on prune),
//   M10 (bounded read-cache free-space eviction), M16 (admin SO_PEERCRED &
//   cd-export-pdf path/symlink/FIFO hardening), H9/M6 (v2 chunked AES-256-GCM
//   AEAD + scrypt KDF + v1 read compat), and L1/L2/L4/L5/L6/L7/L8/L9.
// ============================================================================

TEST(CloudDriveJournalTest,
     Batch4M8M9L8FastFingerprintConflictDedupPreserveAndDirCheck) {
  TempDirGuard tmp("cd_b4_m8_m9");

  // L8: symlink dir rejected with -ELOOP; pre-existing 0777 dir tightened to 0700.
  {
    std::string real_dir = tmp.path() + "/real_j";
    ASSERT_EQ(::mkdir(real_dir.c_str(), 0777), 0);
    ASSERT_EQ(::chmod(real_dir.c_str(), 0777), 0);
    std::string sym_dir = tmp.path() + "/sym_j";
    ASSERT_EQ(::symlink(real_dir.c_str(), sym_dir.c_str()), 0);
    UploadJournal sym_j(sym_dir, Provider::kOneDrive);
    EXPECT_EQ(sym_j.init(), -ELOOP);

    UploadJournal perm_j(real_dir, Provider::kOneDrive);
    ASSERT_EQ(perm_j.init(), 0);
    struct stat st {};
    ASSERT_EQ(::lstat(real_dir.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0777, 0700u);
  }

  // M8: Under fast_fingerprint=true, two distinct edits of the EXACT same size
  // must NOT be deduplicated as duplicates on conflict; identical edits still
  // deduplicate cleanly after upgrading to real SHA-256.
  {
    std::string jdir = tmp.path() + "/j_m8";
    UploadJournal journal(jdir, Provider::kGoogleDrive, /*min_free_bytes=*/0,
                          /*max_failed_entries=*/2, /*fast_fingerprint=*/true);
    ASSERT_EQ(journal.init(), 0);

    std::string data_a(4096, 'A');
    std::string data_b(4096, 'B');
    struct iovec iov_a { data_a.data(), data_a.size() };
    struct iovec iov_b { data_b.data(), data_b.size() };
    IovecUploadSource src_a(&iov_a, 1);
    IovecUploadSource src_b(&iov_b, 1);

    UploadJournalEntry e1, e2, e3;
    ASSERT_EQ(journal.begin_upload("/doc.txt", "id-1", "root", "doc.txt", "v1",
                                   &src_a, &e1),
              0);
    EXPECT_EQ(e1.content_sha256, "fast:4096");
    journal.mark_conflict(e1.entry_id, "v2", -EEXIST);

    ASSERT_EQ(journal.begin_upload("/doc.txt", "id-1", "root", "doc.txt", "v1",
                                   &src_b, &e2),
              0);
    EXPECT_EQ(e2.content_sha256, "fast:4096");
    journal.mark_conflict(e2.entry_id, "v2", -EEXIST);

    auto entries = journal.list_entries();
    ASSERT_EQ(entries.size(), 2u) << "Distinct same-size conflict was lost!";
    EXPECT_EQ(entries[0].state, JournalState::kConflict);
    EXPECT_EQ(entries[1].state, JournalState::kConflict);
    EXPECT_NE(entries[0].content_sha256, entries[1].content_sha256);
    EXPECT_EQ(entries[0].content_sha256.rfind("fast:", 0), std::string::npos);
    EXPECT_EQ(entries[1].content_sha256.rfind("fast:", 0), std::string::npos);

    // A 3rd conflict with identical content to data_a deduplicates cleanly.
    ASSERT_EQ(journal.begin_upload("/doc.txt", "id-1", "root", "doc.txt", "v1",
                                   &src_a, &e3),
              0);
    journal.mark_conflict(e3.entry_id, "v2", -EEXIST);
    EXPECT_EQ(journal.list_entries().size(), 2u);

    // M9: Even when max_failed_entries=2 and we add 2 more distinct conflicts
    // (total 4 conflicts) plus 4 kFailed entries, ALL 4 kConflict entries MUST
    // be preserved while kFailed is pruned down to 2!
    std::string data_c(4096, 'C');
    std::string data_d(4096, 'D');
    struct iovec iov_c { data_c.data(), data_c.size() };
    struct iovec iov_d { data_d.data(), data_d.size() };
    IovecUploadSource src_c(&iov_c, 1);
    IovecUploadSource src_d(&iov_d, 1);
    UploadJournalEntry e4, e5;
    ASSERT_EQ(journal.begin_upload("/doc2.txt", "id-2", "root", "doc2.txt", "v1",
                                   &src_c, &e4),
              0);
    journal.mark_conflict(e4.entry_id, "v2", -EEXIST);
    ASSERT_EQ(journal.begin_upload("/doc3.txt", "id-3", "root", "doc3.txt", "v1",
                                   &src_d, &e5),
              0);
    journal.mark_conflict(e5.entry_id, "v2", -EEXIST);

    for (int i = 0; i < 4; ++i) {
      UploadJournalEntry fe;
      std::string p = "/fail_" + std::to_string(i) + ".bin";
      ASSERT_EQ(journal.begin_upload(p, "", "root", "f" + std::to_string(i), "",
                                     &src_a, &fe),
                0);
      journal.mark_failed(fe.entry_id, -EIO);
    }

    size_t conflicts = 0, failed = 0;
    for (const auto &ent : journal.list_entries()) {
      if (ent.state == JournalState::kConflict) ++conflicts;
      if (ent.state == JournalState::kFailed) ++failed;
    }
    EXPECT_EQ(conflicts, 4u) << "kConflict user copies must never be pruned!";
    EXPECT_EQ(failed, 2u);
  }
}

TEST(CloudDriveReadCacheTest,
     Batch4M10L8L9BoundedSpaceEvictionDirHardeningAndParseMetaOverflow) {
  TempDirGuard tmp("cd_b4_m10_l9");

  // L8: symlink read-cache dir rejected with -ELOOP.
  {
    std::string real_d = tmp.path() + "/real_rc";
    ASSERT_EQ(::mkdir(real_d.c_str(), 0700), 0);
    std::string sym_d = tmp.path() + "/sym_rc";
    ASSERT_EQ(::symlink(real_d.c_str(), sym_d.c_str()), 0);
    SparseReadCache sym_rc(sym_d, 1024 * 1024, 4096, 0);
    EXPECT_EQ(sym_rc.init(), -ELOOP);
  }

  // M10: Populate 6 entries with min_free_bytes=0, then reopen with an
  // unattainable min_free_bytes (external disk pressure exceeding cache size).
  // Both write_aligned_blocks and begin_direct_write must return -ENOSPC
  // WITHOUT evicting any of the 6 cached entries!
  std::string rc_dir = tmp.path() + "/rc_m10";
  {
    SparseReadCache rc(rc_dir, 4ULL * 1024 * 1024, 4096, /*min_free=*/0);
    ASSERT_EQ(rc.init(), 0);
    std::string blk(4096, 'X');
    for (int i = 0; i < 6; ++i) {
      std::string k = SparseReadCache::make_key(
          Provider::kGoogleDrive, "id-" + std::to_string(i), "v1");
      ASSERT_EQ(rc.write_aligned_blocks(k, "id-" + std::to_string(i), 4096, 0,
                                        blk.data(), blk.size()),
                0);
    }
    rc.flush_dirty_meta();
    ASSERT_EQ(rc.entry_count(), 6u);
  }
  {
    // min_free_bytes = 1 PiB (>> any real host free space and >> cache size).
    const uint64_t kHugeWatermark = 1ULL << 50;
    SparseReadCache rc(rc_dir, 4ULL * 1024 * 1024, 4096, kHugeWatermark);
    ASSERT_EQ(rc.init(), 0);
    ASSERT_EQ(rc.entry_count(), 6u);

    std::string blk(4096, 'Y');
    std::string k_new = SparseReadCache::make_key(Provider::kGoogleDrive,
                                                  "id-new", "v1");
    EXPECT_EQ(rc.write_aligned_blocks(k_new, "id-new", 4096, 0, blk.data(),
                                      blk.size()),
              -ENOSPC);
    SparseReadCache::DirectWriteHandle dwh;
    EXPECT_EQ(rc.begin_direct_write(k_new, "id-new", 4096, 0, 4096, &dwh),
              -ENOSPC);
    EXPECT_EQ(rc.entry_count(), 6u)
        << "External disk pressure must not wipe existing read cache entries!";
  }

  // L9: Malformed .meta file with id_len = 0xFFFFFFFD (would wrap id_len + 4
  // in 32-bit unsigned arithmetic!) with a valid CRC32 must be rejected cleanly.
  {
    std::string bad_dir = tmp.path() + "/rc_l9";
    ASSERT_EQ(::mkdir(bad_dir.c_str(), 0700), 0);
    std::string body;
    body.append("CDRC", 4);
    auto put32 = [&](uint32_t v) {
      char b[4] = {static_cast<char>(v & 0xff),
                   static_cast<char>((v >> 8) & 0xff),
                   static_cast<char>((v >> 16) & 0xff),
                   static_cast<char>((v >> 24) & 0xff)};
      body.append(b, 4);
    };
    auto put64 = [&](uint64_t v) {
      for (int i = 0; i < 8; ++i) {
        body.push_back(static_cast<char>((v >> (i * 8)) & 0xff));
      }
    };
    put32(1);      // kMetaVersion
    put64(4096);   // file_size
    put64(4096);   // block_size
    put64(100);    // last_access_sec
    put64(4096);   // present_bytes
    put32(0xFFFFFFFDu);  // malicious id_len (wraps id_len + 4 to 1!)
    body.append("AB", 2);
    uint32_t crc = static_cast<uint32_t>(
        ::crc32(0L, reinterpret_cast<const Bytef *>(body.data()),
                static_cast<uInt>(body.size())));
    put32(crc);

    std::string mp = bad_dir + "/evilkey.meta";
    int fd = ::open(mp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(::write(fd, body.data(), body.size()),
              static_cast<ssize_t>(body.size()));
    ::close(fd);

    SparseReadCache rc(bad_dir, 4ULL * 1024 * 1024, 4096, 0);
    ASSERT_EQ(rc.init(), 0);
    EXPECT_EQ(rc.entry_count(), 0u);
    EXPECT_NE(::access(mp.c_str(), F_OK), 0);
  }
}

TEST(CloudDriveAdminTest, Batch4M16L6ExportPdfHardeningAndBusyServerReject) {
  TempDirGuard tmp("cd_b4_m16_l6");

  // L6: Admin server with 8 busy clients rejects the 9th immediately with
  // ERROR busy without stalling accept or stop().
  {
    std::string sock_path = tmp.path() + "/admin.sock";
    std::mutex gate_mu;
    std::condition_variable gate_cv;
    std::atomic<int> in_handler{0};
    bool release_handlers = false;

    CloudDriveAdminServer srv(sock_path, [&](std::string_view cmd) {
      if (cmd == "hold") {
        in_handler.fetch_add(1, std::memory_order_acq_rel);
        std::unique_lock<std::mutex> lk(gate_mu);
        gate_cv.wait_for(lk, std::chrono::seconds(5),
                         [&]() { return release_handlers; });
        return std::string("OK held\n");
      }
      return std::string("OK fast\n");
    });
    ASSERT_EQ(srv.start(), 0);

    std::vector<std::thread> holders;
    for (int i = 0; i < 8; ++i) {
      holders.emplace_back([&]() {
        std::string resp;
        int rc = send_admin_command(sock_path, "hold", &resp, 5000);
        EXPECT_EQ(rc, 0);
      });
    }
    for (int w = 0; w < 200 && in_handler.load(std::memory_order_acquire) < 8;
         ++w) {
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    ASSERT_EQ(in_handler.load(std::memory_order_acquire), 8);

    // 9th client must get fast busy rejection (< 500ms), NOT stall on accept.
    auto t0 = std::chrono::steady_clock::now();
    std::string busy_resp;
    int r9 = send_admin_command(sock_path, "ping", &busy_resp, 2000);
    auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                     std::chrono::steady_clock::now() - t0)
                     .count();
    EXPECT_EQ(r9, 0);
    EXPECT_NE(busy_resp.find("ERROR busy"), std::string::npos) << busy_resp;
    EXPECT_LT(dt_ms, 500);

    {
      std::lock_guard<std::mutex> lk(gate_mu);
      release_handlers = true;
    }
    gate_cv.notify_all();
    for (auto &t : holders) t.join();
    srv.stop();
  }

  // M16: cd-export-pdf rejects relative paths, "..", system dirs, symlinks,
  // and FIFOs, while exporting valid regular files with mode 0600 over the
  // SO_PEERCRED-verified admin socket.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "tok";
    cfg.access_token_expiry = static_cast<int64_t>(::time(nullptr)) + 3600;
    cfg.api_base_url = "https://graph.mock.local/v1.0";
    cfg.admin_socket_path = tmp.path() + "/export.sock";
    cfg.read_cache = false;
    cfg.journal_dir = tmp.path() + "/j";
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    {
      std::lock_guard<std::mutex> lk(shared->admin_rpc_mu);
      shared->admin_store_factory = [&]() -> std::unique_ptr<CloudDriveStore> {
        auto tr = std::make_unique<FakeHttpTransport>(
            [](const FakeHttpTransport::RecordedRequest &req,
               HttpResponse &resp) -> int {
              resp.status = 200;
              if (req.url.find("/me/drive") != std::string::npos &&
                  req.url.find("/root") == std::string::npos) {
                resp.body = R"({"id":"drv-1","driveType":"personal"})";
                return 0;
              }
              if (req.url.find("/drives/drv-1/root") != std::string::npos &&
                  req.url.find("report.docx") == std::string::npos) {
                resp.body = R"({"id":"root","name":"root","folder":{}})";
                return 0;
              }
              if (req.url.find("format=pdf") != std::string::npos) {
                resp.status = 302;
                resp.headers.push_back({"Location", "https://cdn.mock/doc.pdf"});
                return 0;
              }
              if (req.url == "https://cdn.mock/doc.pdf") {
                resp.body = "%PDF-1.7 TESTDOC";
                return 0;
              }
              if (req.url.find("report.docx") != std::string::npos ||
                  req.url.find("/items/root/children") != std::string::npos) {
                if (req.url.find("/children") != std::string::npos) {
                  resp.body =
                      R"({"value":[{"id":"doc1","name":"report.docx","size":100,"eTag":"e1","file":{}}]})";
                } else {
                  resp.body =
                      R"({"id":"doc1","name":"report.docx","size":100,"eTag":"e1","file":{}})";
                }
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

    auto run_cmd = [&](const std::string &cmd) -> std::string {
      std::string resp;
      EXPECT_EQ(send_admin_command(cfg.admin_socket_path, cmd, &resp), 0);
      return resp;
    };

    // Unsafe paths rejected.
    EXPECT_NE(run_cmd("cd-export-pdf /report.docx relative.pdf").find("ERROR"),
              std::string::npos);
    EXPECT_NE(
        run_cmd("cd-export-pdf /report.docx /tmp/../etc/evil.pdf").find("ERROR"),
        std::string::npos);
    EXPECT_NE(run_cmd("cd-export-pdf /report.docx /etc/ossfs2_test_no.pdf")
                  .find("ERROR"),
              std::string::npos);

    // Symlink target rejected (ELOOP) without modifying target.
    std::string real_victim = tmp.path() + "/victim.txt";
    {
      std::ofstream ofs(real_victim);
      ofs << "DO_NOT_OVERWRITE";
    }
    std::string sym_out = tmp.path() + "/out_sym.pdf";
    ASSERT_EQ(::symlink(real_victim.c_str(), sym_out.c_str()), 0);
    std::string sym_resp =
        run_cmd("cd-export-pdf /report.docx \"" + sym_out + "\"");
    EXPECT_NE(sym_resp.find("ERROR"), std::string::npos) << sym_resp;
    {
      std::ifstream ifs(real_victim);
      std::string content;
      std::getline(ifs, content);
      EXPECT_EQ(content, "DO_NOT_OVERWRITE");
    }

    // Pre-existing FIFO target rejected immediately without blocking.
    std::string fifo_out = tmp.path() + "/out.fifo";
    ASSERT_EQ(::mkfifo(fifo_out.c_str(), 0600), 0);
    std::string fifo_resp =
        run_cmd("cd-export-pdf /report.docx \"" + fifo_out + "\"");
    EXPECT_NE(fifo_resp.find("ERROR"), std::string::npos) << fifo_resp;

    // Valid regular file path succeeds with 0600 permissions.
    std::string good_out = tmp.path() + "/good.pdf";
    std::string ok_resp =
        run_cmd("cd-export-pdf /report.docx \"" + good_out + "\"");
    EXPECT_EQ(ok_resp.rfind("OK exported 16 bytes", 0), 0u) << ok_resp;
    struct stat gst {};
    ASSERT_EQ(::lstat(good_out.c_str(), &gst), 0);
    EXPECT_EQ(gst.st_mode & 0777, 0600u);
  }
}

TEST(CloudDriveCryptTest,
     Batch4H9M6L7CryptV2AeadTamperDetectionKdfLegacyCompatAndBypassBlock) {
  // M6: Config validation & v2 default vs v1 scrypt/PBKDF2 key separation.
  {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid";
    cfg.client_secret = "csec";
    cfg.refresh_token = "rt";
    cfg.crypt_password = "pass";
    cfg.crypt_format = "v3";
    std::string err;
    EXPECT_EQ(cfg.finalize(&err), -EINVAL);
    cfg.crypt_format = "v1";
    ASSERT_EQ(cfg.finalize(&err), 0) << err;
    std::string js = cfg.to_json();
    EXPECT_NE(js.find("\"crypt_format\": \"v1\""), std::string::npos);
    CloudDriveConfig cfg2;
    ASSERT_EQ(parse_cloud_drive_config(js, &cfg2, &err), 0) << err;
    EXPECT_EQ(cfg2.crypt_format, "v1");
  }

  auto crypt_v2 = std::make_shared<CloudDriveCrypt>(
      "v2-strong-passphrase", "unique-mount-salt", "standard", "v2");
  auto crypt_v1 = std::make_shared<CloudDriveCrypt>(
      "v2-strong-passphrase", "unique-mount-salt", "standard", "v1");
  ASSERT_TRUE(crypt_v2->valid());
  ASSERT_TRUE(crypt_v1->valid());
  EXPECT_EQ(crypt_v2->format_version(), 2);
  EXPECT_EQ(crypt_v1->format_version(), 1);

  std::string enc_v2, enc_v1, dec;
  int dec_ver = 0;
  ASSERT_TRUE(crypt_v2->encrypt_filename("secret.bin", &enc_v2));
  ASSERT_TRUE(crypt_v1->encrypt_filename("secret.bin", &enc_v1));
  EXPECT_EQ(enc_v2.rfind("en2.", 0), 0u);
  EXPECT_EQ(enc_v1.rfind("enc.", 0), 0u);
  // Different KDF keys produce different ciphertexts beyond just the prefix.
  EXPECT_NE(enc_v2.substr(4), enc_v1.substr(4));
  // v2 instance transparently decrypts BOTH v2 ("en2.") and legacy v1 ("enc.").
  ASSERT_TRUE(crypt_v2->decrypt_filename(enc_v2, &dec, &dec_ver));
  EXPECT_EQ(dec, "secret.bin");
  EXPECT_EQ(dec_ver, 2);
  ASSERT_TRUE(crypt_v2->decrypt_filename(enc_v1, &dec, &dec_ver));
  EXPECT_EQ(dec, "secret.bin");
  EXPECT_EQ(dec_ver, 1);

  // In-memory mock provider tracking stored remote blobs so we can tamper with
  // ciphertext, tags, chunk ordering, truncation, and inject legacy v1 blobs.
  struct RemoteBlob {
    std::string id;
    std::string name;
    std::string bytes;
    std::string version;
  };
  std::unordered_map<std::string, RemoteBlob> blobs;
  int inner_bypass_calls = 0;

  class InMemApi : public ICloudDriveApi {
   public:
    InMemApi(std::unordered_map<std::string, RemoteBlob> *b, int *bypass_cnt)
        : blobs_(b), bypass_cnt_(bypass_cnt) {}
    Provider provider() const override { return Provider::kBaidu; }
    int get_root(DriveItem *out) override {
      out->id = "root";
      out->name = "root";
      out->is_dir = true;
      return 0;
    }
    int get_item(const std::string &id, DriveItem *out) override {
      auto it = blobs_->find(id);
      if (it == blobs_->end()) return -ENOENT;
      out->id = it->second.id;
      out->name = it->second.name;
      out->size = it->second.bytes.size();
      out->version = it->second.version;
      return 0;
    }
    int find_children(const std::string &, std::string_view name,
                      std::vector<DriveItem> *out) override {
      out->clear();
      for (const auto &[id, b] : *blobs_) {
        if (b.name == name) {
          DriveItem di;
          di.id = b.id;
          di.name = b.name;
          di.size = b.bytes.size();
          di.version = b.version;
          out->push_back(std::move(di));
        }
      }
      return 0;
    }
    int list_children(const std::string &, std::vector<DriveItem> *out,
                      std::string *page_token, int = 0) override {
      if (page_token) page_token->clear();
      for (const auto &[id, b] : *blobs_) {
        DriveItem di;
        di.id = b.id;
        di.name = b.name;
        di.size = b.bytes.size();
        di.version = b.version;
        out->push_back(std::move(di));
      }
      return 0;
    }
    ssize_t download(const DriveItem &item, uint64_t offset, uint64_t size,
                     ResponseSink *sink) override {
      auto it = blobs_->find(item.id);
      if (it == blobs_->end()) return -ENOENT;
      const std::string &data = it->second.bytes;
      if (offset >= data.size()) return 0;
      size_t n = static_cast<size_t>(
          std::min<uint64_t>(size, data.size() - offset));
      // Deliver in small 4096-byte fragments to stress streaming chunk reassembly.
      size_t done = 0;
      while (done < n) {
        size_t step = std::min<size_t>(4096, n - done);
        ssize_t w = sink->write(data.data() + offset + done, step);
        if (w < 0) return w;
        done += step;
      }
      return static_cast<ssize_t>(done);
    }
    int create_folder(const std::string &, std::string_view,
                      DriveItem *) override {
      return -ENOTSUP;
    }
    int upload_new(const std::string &, std::string_view name,
                   UploadSource *src, DriveItem *out,
                   UploadSessionState * = nullptr) override {
      std::string id = "b-" + std::to_string(blobs_->size() + 1);
      std::string buf(src->size(), '\0');
      size_t off = 0;
      while (off < buf.size()) {
        size_t step = std::min<size_t>(16384, buf.size() - off);
        ssize_t r = src->pread(buf.data() + off, step, off);
        if (r <= 0) return r < 0 ? static_cast<int>(r) : -EIO;
        off += static_cast<size_t>(r);
      }
      (*blobs_)[id] = RemoteBlob{id, std::string(name), buf, "v1"};
      if (out) {
        out->id = id;
        out->name = std::string(name);
        out->size = buf.size();
        out->version = "v1";
      }
      return 0;
    }
    int upload_replace(const DriveItem &, UploadSource *, DriveItem *,
                       UploadSessionState * = nullptr,
                       const std::string * = nullptr) override {
      return -ENOTSUP;
    }
    int move(const DriveItem &, const std::string &, std::string_view,
             DriveItem *) override {
      return -ENOTSUP;
    }
    int remove(const DriveItem &) override { return 0; }
    int get_quota(DriveQuota *) override { return -ENOTSUP; }
    int rapid_upload(const std::string &, std::string_view, const std::string &,
                     const std::string &, uint64_t, DriveItem *) override {
      ++(*bypass_cnt_);
      return 0;
    }
    int transfer_share(const std::string &, const std::string &,
                       const std::string &, const std::vector<uint64_t> &,
                       const std::string &) override {
      ++(*bypass_cnt_);
      return 0;
    }
    int cloud_dl_action(const std::string &, const std::string &,
                        const std::string &, std::string *) override {
      ++(*bypass_cnt_);
      return 0;
    }

   private:
    std::unordered_map<std::string, RemoteBlob> *blobs_;
    int *bypass_cnt_;
  };

  auto api_v2 = new_crypt_cloud_drive_api(
      std::make_unique<InMemApi>(&blobs, &inner_bypass_calls), crypt_v2);

  // L7: rapid_upload, transfer_share, cloud_dl_action must return -ENOTSUP and
  // NEVER reach inner provider API!
  {
    DriveItem dummy;
    std::string res;
    EXPECT_EQ(api_v2->rapid_upload("root", "a.bin", "md5", "smd5", 10, &dummy),
              -ENOTSUP);
    EXPECT_EQ(api_v2->transfer_share("sid", "uk", "r", {1}, "/"), -ENOTSUP);
    EXPECT_EQ(api_v2->cloud_dl_action("add_task", "http://x", "/", &res),
              -ENOTSUP);
    EXPECT_EQ(inner_bypass_calls, 0);
  }

  // Upload a 150 KiB multi-chunk plaintext (2 full 64 KiB chunks + 22 KiB tail).
  const size_t kPlainLen = 150 * 1024;
  std::string plain(kPlainLen, '\0');
  for (size_t i = 0; i < kPlainLen; ++i) {
    plain[i] = static_cast<char>((i * 131 + 17) & 0xFF);
  }
  struct iovec piov { plain.data(), plain.size() };
  IovecUploadSource psrc(&piov, 1);

  DriveItem v2_item;
  ASSERT_EQ(api_v2->upload_new("root", "multi.bin", &psrc, &v2_item), 0);
  EXPECT_EQ(v2_item.size, kPlainLen);
  const auto &raw_v2 = blobs.at(v2_item.id);
  EXPECT_EQ(raw_v2.name.rfind("en2.", 0), 0u);
  EXPECT_EQ(raw_v2.bytes.compare(0, 8, "OSSCDEN2"), 0);
  EXPECT_EQ(raw_v2.bytes.size(), CloudDriveCrypt::encrypted_size_v2(kPlainLen));
  EXPECT_EQ(raw_v2.bytes.size(), 24u + kPlainLen + 3u * 16u);

  class VecSink : public ResponseSink {
   public:
    void reset() override { out.clear(); }
    ssize_t write(const void *buf, size_t n) override {
      out.append(static_cast<const char *>(buf), n);
      return static_cast<ssize_t>(n);
    }
    std::string out;
  };

  // Full download + unaligned random-access reads spanning chunk boundaries.
  {
    VecSink s;
    ASSERT_EQ(api_v2->download(v2_item, 0, kPlainLen, &s),
              static_cast<ssize_t>(kPlainLen));
    EXPECT_EQ(s.out, plain);
  }
  for (auto [off, len] : std::vector<std::pair<uint64_t, uint64_t>>{
           {4099, 100}, {65000, 2000}, {131000, 1000}, {kPlainLen - 77, 77}}) {
    VecSink s;
    ASSERT_EQ(api_v2->download(v2_item, off, len, &s),
              static_cast<ssize_t>(len));
    EXPECT_EQ(s.out, plain.substr(off, len));
  }

  // Tamper checks (bump version each time to bypass cached header).
  const std::string pristine = blobs[v2_item.id].bytes;
  auto expect_tamper_eio = [&](const std::string &corrupted,
                               const std::string &ver,
                               uint64_t off, uint64_t len) {
    blobs[v2_item.id].bytes = corrupted;
    blobs[v2_item.id].version = ver;
    DriveItem cur;
    ASSERT_EQ(api_v2->get_item(v2_item.id, &cur), 0);
    VecSink s;
    ssize_t r = api_v2->download(cur, off, len, &s);
    EXPECT_EQ(r, -EIO) << "Tamper (" << ver << ") was NOT rejected with -EIO!";
  };

  // 1) 1-bit ciphertext flip inside chunk 1.
  {
    std::string bad = pristine;
    bad[24 + CloudDriveCrypt::kV2ChunkCipherSize + 123] ^= 0x01;
    expect_tamper_eio(bad, "tamper-ct", 0, kPlainLen);
  }
  // 2) 1-bit GCM tag flip at end of chunk 0.
  {
    std::string bad = pristine;
    bad[24 + CloudDriveCrypt::kV2ChunkPlainSize + 10] ^= 0x80;
    expect_tamper_eio(bad, "tamper-tag", 0, 4096);
  }
  // 3) Swap chunk 0 and chunk 1 (both valid 64 KiB chunks with valid tags,
  //    wrong chunk_idx in IV + AAD!).
  {
    std::string bad = pristine;
    std::string c0 = bad.substr(24, CloudDriveCrypt::kV2ChunkCipherSize);
    std::string c1 = bad.substr(24 + CloudDriveCrypt::kV2ChunkCipherSize,
                                CloudDriveCrypt::kV2ChunkCipherSize);
    bad.replace(24, CloudDriveCrypt::kV2ChunkCipherSize, c1);
    bad.replace(24 + CloudDriveCrypt::kV2ChunkCipherSize,
                CloudDriveCrypt::kV2ChunkCipherSize, c0);
    expect_tamper_eio(bad, "tamper-swap", 0, 4096);
  }
  // 4) Whole-chunk truncation: drop chunk 2 so remote blob is exact 2 chunks
  //    (chunk 1 has is_final=0 in AAD, expected is_final=1 -> MUST fail!).
  {
    std::string bad =
        pristine.substr(0, 24 + 2 * CloudDriveCrypt::kV2ChunkCipherSize);
    expect_tamper_eio(bad, "tamper-trunc-chunk", 0, 128 * 1024);
  }
  // 5) Mid-chunk tail truncation (drop 10 bytes from tail).
  {
    std::string bad = pristine.substr(0, pristine.size() - 10);
    expect_tamper_eio(bad, "tamper-trunc-tail", 0, kPlainLen);
  }
  // 6) Tiny corrupt truncation (24B header + 6B garbage < 16B tag).
  {
    std::string bad = pristine.substr(0, 30);
    expect_tamper_eio(bad, "tamper-trunc-tiny", 0, 30);
  }

  // Backward compatibility: upload a legacy v1 file via crypt_v1, then find &
  // decrypt it seamlessly through crypt_v2!
  auto api_v1 = new_crypt_cloud_drive_api(
      std::make_unique<InMemApi>(&blobs, &inner_bypass_calls), crypt_v1);
  std::string leg_plain = "Legacy v1 payload surviving upgrade to v2 AEAD!";
  struct iovec liov { leg_plain.data(), leg_plain.size() };
  IovecUploadSource lsrc(&liov, 1);
  DriveItem v1_up;
  ASSERT_EQ(api_v1->upload_new("root", "legacy.txt", &lsrc, &v1_up), 0);
  EXPECT_EQ(blobs.at(v1_up.id).name.rfind("enc.", 0), 0u);
  EXPECT_EQ(blobs.at(v1_up.id).bytes.compare(0, 8, "OSSCDENC"), 0);

  std::vector<DriveItem> found;
  ASSERT_EQ(api_v2->find_children("root", "legacy.txt", &found), 0);
  ASSERT_EQ(found.size(), 1u);
  EXPECT_EQ(found[0].name, "legacy.txt");
  EXPECT_EQ(found[0].size, leg_plain.size());
  {
    VecSink s;
    ASSERT_EQ(api_v2->download(found[0], 0, leg_plain.size(), &s),
              static_cast<ssize_t>(leg_plain.size()));
    EXPECT_EQ(s.out, leg_plain);
  }
  {
    VecSink s;
    ASSERT_EQ(api_v2->download(found[0], 7, 10, &s), 10);
    EXPECT_EQ(s.out, leg_plain.substr(7, 10));
  }
}

TEST(CloudDriveApiTest,
     Batch4L1L2L4L5L8L9LowItemsHardening) {
  TempDirGuard tmp("cd_b4_low");

  // L5: parse_oauth_callback_input rejects raw code when expected_state is set,
  // and prioritizes state mismatch over error=.
  {
    std::string code, err;
    EXPECT_EQ(parse_oauth_callback_input("bare-code-no-state", "st-123", &code,
                                         &err),
              -EACCES);
    EXPECT_NE(err.find("state"), std::string::npos);

    EXPECT_EQ(parse_oauth_callback_input("/?error=access_denied&state=wrong",
                                         "st-123", &code, &err),
              -EACCES);
    EXPECT_NE(err.find("state mismatch"), std::string::npos) << err;
  }

  // L8: write_secret_file_atomic refuses symlink targets (-ELOOP) and writes
  // regular secret files with 0600 mode.
  {
    std::string victim = tmp.path() + "/secret_victim";
    {
      std::ofstream ofs(victim);
      ofs << "KEEP_ME";
    }
    std::string sym = tmp.path() + "/secret_sym";
    ASSERT_EQ(::symlink(victim.c_str(), sym.c_str()), 0);
    std::string err;
    EXPECT_EQ(write_secret_file_atomic(sym, "NEW_SECRET", &err), -ELOOP);
    {
      std::ifstream ifs(victim);
      std::string s;
      std::getline(ifs, s);
      EXPECT_EQ(s, "KEEP_ME");
    }

    std::string good = tmp.path() + "/secret_good";
    ASSERT_EQ(write_secret_file_atomic(good, "TOP_SECRET", &err), 0) << err;
    struct stat st {};
    ASSERT_EQ(::lstat(good.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0777, 0600u);
  }

  // L9: IdPathCache::list_cached_dir_children_after seeks past >4096 entries
  // and jumps over large nested subdirectories in O(log N).
  {
    IdPathCache cache(60ULL * 1000 * 1000, 60ULL * 1000 * 1000, 10000);
    for (int i = 0; i < 4500; ++i) {
      char nb[32];
      snprintf(nb, sizeof(nb), "f_%04d.txt", i);
      DriveItem di;
      di.id = "id-" + std::to_string(i);
      di.name = nb;
      di.size = 128;
      cache.put(std::string("/big/") + std::string(nb), di);
    }
    // Insert a subdirectory right after f_4200 with 200 grandchildren.
    DriveItem sub;
    sub.id = "sub-id";
    sub.name = "f_4200_sub";
    sub.is_dir = true;
    cache.put("/big/f_4200_sub", sub);
    for (int j = 0; j < 200; ++j) {
      DriveItem gc;
      gc.id = "gc-" + std::to_string(j);
      gc.name = "child_" + std::to_string(j);
      gc.size = 64;
      cache.put("/big/f_4200_sub/" + gc.name, gc);
    }

    std::vector<DriveItem> out;
    cache.list_cached_dir_children_after("/big", "f_4200.txt", &out, 10);
    ASSERT_EQ(out.size(), 10u);
    EXPECT_EQ(out[0].name, "f_4200_sub");
    EXPECT_EQ(out[1].name, "f_4201.txt");
    EXPECT_EQ(out[9].name, "f_4209.txt");
  }

  // L1 (size-class IoBufferPool reuse across different sizes in same 128 KiB
  // bucket) + L2 (OneDrive QuickXorUploadSource disables raw_fd sendfile on
  // plain HTTP >= 256 KiB FdUploadSource) + L4 (CurlHttpTransport atomic stats
  // & non-owner-thread shutdown without hang/leak).
  INIT_PHOTON();
  MockCloudHttpServer od_srv(Provider::kOneDrive);
  uint16_t port = od_srv.start();
  ASSERT_GT(port, 0);

  // L1: Two different odd sizes in the 128 KiB class (100 KiB then 120 KiB)
  // reuse the same pooled 128 KiB slab via PhotonHttpTransport!
  {
    class SinkCounter : public ResponseSink {
     public:
      void reset() override { nbytes = 0; }
      ssize_t write(const void *, size_t n) override {
        nbytes += n;
        return static_cast<ssize_t>(n);
      }
      size_t nbytes = 0;
    };
    PhotonTransportOptions o1;
    o1.verify_peer = false;
    o1.io_buffer_size = 100 * 1024;
    PhotonHttpTransport t1(o1);
    SinkCounter s1;
    HttpRequest r1;
    r1.method = HttpMethod::kGet;
    r1.url = "http://127.0.0.1:" + std::to_string(port) + "/v1.0/me/drive";
    r1.sink = &s1;
    HttpResponse resp1;
    ASSERT_EQ(t1.send(r1, resp1), 0);
    EXPECT_GT(s1.nbytes, 0u);

    PhotonTransportOptions o2;
    o2.verify_peer = false;
    o2.io_buffer_size = 120 * 1024;  // different exact size, SAME 128 KiB class!
    PhotonHttpTransport t2(o2);
    SinkCounter s2;
    HttpRequest r2 = r1;
    r2.sink = &s2;
    HttpResponse resp2;
    ASSERT_EQ(t2.send(r2, resp2), 0);
    EXPECT_GE(t2.transport_stats().pool_buf_hits, 1u);
  }

  // L2: Upload a 300 KiB FdUploadSource (>= 256 KiB zero-copy threshold) to
  // plain-HTTP OneDrive mock; QuickXorUploadSource::raw_fd()==-1 ensures pread
  // feeds QuickXorHasher rather than bypassing it via sendfile().
  {
    std::string fpath = tmp.path() + "/qxh_300k.bin";
    const size_t kLen = 300 * 1024;
    std::string data(kLen, '\0');
    for (size_t i = 0; i < kLen; ++i) {
      data[i] = static_cast<char>((i * 29 + 7) & 0xFF);
    }
    int fd = ::open(fpath.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(::write(fd, data.data(), data.size()),
              static_cast<ssize_t>(data.size()));
    FdUploadSource fd_src(fd, 0, data.size());

    CloudDriveConfig cfg;
    cfg.provider = Provider::kOneDrive;
    cfg.client_id = "cid";
    cfg.refresh_token = "rt";
    cfg.access_token = "tok";
    cfg.access_token_expiry = static_cast<int64_t>(::time(nullptr)) + 3600;
    cfg.api_base_url = "http://127.0.0.1:" + std::to_string(port) + "/v1.0";
    cfg.upload_cutoff = 1024 * 1024;  // simple PUT over plain HTTP
    std::string err;
    ASSERT_EQ(cfg.finalize(&err), 0) << err;

    auto shared = make_cloud_drive_shared(cfg);
    PhotonTransportOptions topts;
    topts.verify_peer = false;
    auto api = new_onedrive_api(cfg, shared->tokens,
                                std::make_unique<PhotonHttpTransport>(topts),
                                shared->download_urls, shared->provider_shared);
    DriveItem out;
    ASSERT_EQ(api->upload_new("root-id", "qxh_300k.bin", &fd_src, &out), 0);
    EXPECT_EQ(out.size, kLen);
    ::close(fd);
  }

#ifdef OSSFS_HAVE_LIBCURL
  // L4: Start single-shard Photon CurlHttpTransport on a Photon thread, query
  // transport_stats() concurrently, then destroy it from a non-owner OS thread!
  {
    PhotonTransportOptions copts;
    copts.verify_peer = false;
    copts.curl_multi_shards = 1;
    auto curl_tr = new_curl_http_transport(copts, /*enable_http2=*/true);
    ASSERT_NE(curl_tr, nullptr);

    HttpRequest req;
    req.method = HttpMethod::kGet;
    req.url = "http://127.0.0.1:" + std::to_string(port) + "/v1.0/me/drive";
    HttpResponse resp;
    ASSERT_EQ(curl_tr->send(req, resp), 0);
    EXPECT_EQ(curl_tr->transport_stats().curl_shards, 1u);

    // Move transport ownership to a non-owner OS thread and destroy it while
    // this Photon vCPU yields cooperatively so the detached Photon pump exits
    // cleanly with zero leak.
    std::atomic<bool> destroyed{false};
    std::thread destroyer([tr = std::move(curl_tr), &destroyed]() mutable {
      EXPECT_EQ(tr->transport_stats().curl_shards, 1u);
      tr.reset();
      destroyed.store(true, std::memory_order_release);
    });
    for (int i = 0; i < 200 && !destroyed.load(std::memory_order_acquire);
         ++i) {
      photon::thread_usleep(5000);
    }
    destroyer.join();
    EXPECT_TRUE(destroyed.load(std::memory_order_acquire));
  }
#endif
}

TEST(CloudDriveCryptTest, MetaCacheScopeIsolatesCryptFromPlainAndDifferentKeys) {
  TempDirGuard tmp("cd_meta_crypt_scope");
  const std::string snap_path = tmp.path() + "/meta_cache.bin";

  auto make_base_cfg = [&]() {
    CloudDriveConfig cfg;
    cfg.provider = Provider::kGoogleDrive;
    cfg.client_id = "cid-meta-scope";
    cfg.client_secret = "csec-meta-scope";
    cfg.refresh_token = "rt-meta-scope";
    cfg.root_folder_id = "root";
    cfg.persist_meta_cache = true;
    cfg.meta_cache_path = snap_path;
    cfg.read_cache = false;
    cfg.journal_dir.clear();
    return cfg;
  };

  // 1. Plain (unencrypted) mount saves a snapshot containing a raw ciphertext
  //    filename like "en2.rawcipher".
  CloudDriveConfig plain_cfg = make_base_cfg();
  std::string err;
  ASSERT_EQ(plain_cfg.finalize(&err), 0) << err;
  auto plain_shared = make_cloud_drive_shared(plain_cfg);
  ASSERT_NE(plain_shared, nullptr);
  EXPECT_EQ(plain_shared->meta_cache_scope.find("|crypt"), std::string::npos);

  DriveItem root_item;
  root_item.id = "root";
  root_item.name = "/";
  root_item.is_dir = true;
  DriveItem raw_child;
  raw_child.id = "fid-raw-1";
  raw_child.name = "en2.rawcipher";
  raw_child.is_dir = false;
  raw_child.size = 1048856;
  plain_shared->id_cache->put("/", root_item);
  plain_shared->id_cache->sync_dir_children("/", {raw_child});
  ASSERT_EQ(plain_shared->id_cache->save_snapshot(
                snap_path, plain_cfg.provider, plain_shared->meta_cache_scope,
                ""),
            0);

  // 2. Crypt v2 mount pointing at the exact same meta_cache_path MUST NOT load
  //    the unencrypted snapshot, and MUST NOT leak password/salt into scope.
  CloudDriveConfig crypt_cfg = make_base_cfg();
  crypt_cfg.crypt_password = "super-secret-password-A";
  crypt_cfg.crypt_salt = "super-secret-salt-A";
  crypt_cfg.crypt_format = "v2";
  crypt_cfg.crypt_filename_encryption = "standard";
  ASSERT_EQ(crypt_cfg.finalize(&err), 0) << err;
  auto crypt_shared = make_cloud_drive_shared(crypt_cfg);
  ASSERT_NE(crypt_shared, nullptr);
  EXPECT_NE(crypt_shared->meta_cache_scope.find("|crypt:v2:standard:"),
            std::string::npos);
  EXPECT_EQ(crypt_shared->meta_cache_scope.find(crypt_cfg.crypt_password),
            std::string::npos);
  EXPECT_EQ(crypt_shared->meta_cache_scope.find(crypt_cfg.crypt_salt),
            std::string::npos);
  EXPECT_NE(crypt_shared->meta_cache_scope, plain_shared->meta_cache_scope);

  DriveItem probe;
  EXPECT_FALSE(crypt_shared->id_cache->get("/en2.rawcipher", &probe));

  // Save crypt v2 snapshot with decrypted filename.
  DriveItem dec_child;
  dec_child.id = "fid-raw-1";
  dec_child.name = "secret.bin";
  dec_child.is_dir = false;
  dec_child.size = 1048576;
  crypt_shared->id_cache->put("/", root_item);
  crypt_shared->id_cache->sync_dir_children("/", {dec_child});
  ASSERT_EQ(crypt_shared->id_cache->save_snapshot(
                snap_path, crypt_cfg.provider, crypt_shared->meta_cache_scope,
                ""),
            0);

  // 3. Same crypt config reloads cleanly.
  auto crypt_reload = make_cloud_drive_shared(crypt_cfg);
  ASSERT_NE(crypt_reload, nullptr);
  EXPECT_TRUE(crypt_reload->id_cache->get("/secret.bin", &probe));
  EXPECT_EQ(probe.size, 1048576u);

  // 4. Different password, format, or filename encryption mode rejects snapshot.
  CloudDriveConfig diff_pw_cfg = crypt_cfg;
  diff_pw_cfg.crypt_password = "super-secret-password-B";
  ASSERT_EQ(diff_pw_cfg.finalize(&err), 0) << err;
  auto diff_pw_shared = make_cloud_drive_shared(diff_pw_cfg);
  EXPECT_NE(diff_pw_shared->meta_cache_scope, crypt_shared->meta_cache_scope);
  EXPECT_FALSE(diff_pw_shared->id_cache->get("/secret.bin", &probe));

  CloudDriveConfig diff_fmt_cfg = crypt_cfg;
  diff_fmt_cfg.crypt_format = "v1";
  ASSERT_EQ(diff_fmt_cfg.finalize(&err), 0) << err;
  auto diff_fmt_shared = make_cloud_drive_shared(diff_fmt_cfg);
  EXPECT_NE(diff_fmt_shared->meta_cache_scope, crypt_shared->meta_cache_scope);
  EXPECT_FALSE(diff_fmt_shared->id_cache->get("/secret.bin", &probe));

  CloudDriveConfig diff_fn_cfg = crypt_cfg;
  diff_fn_cfg.crypt_filename_encryption = "off";
  ASSERT_EQ(diff_fn_cfg.finalize(&err), 0) << err;
  auto diff_fn_shared = make_cloud_drive_shared(diff_fn_cfg);
  EXPECT_NE(diff_fn_shared->meta_cache_scope, crypt_shared->meta_cache_scope);
  EXPECT_FALSE(diff_fn_shared->id_cache->get("/secret.bin", &probe));

  // 5. Unencrypted mount also rejects the crypt snapshot.
  auto plain_reload = make_cloud_drive_shared(plain_cfg);
  EXPECT_FALSE(plain_reload->id_cache->get("/secret.bin", &probe));
}

}  // namespace
}  // namespace clouddrive
}  // namespace OssFileSystem

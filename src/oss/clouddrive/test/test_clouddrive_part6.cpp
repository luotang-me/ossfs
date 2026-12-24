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

  // 2. P0/P26 Direct IovecSink overflow returns non-retryable -EMSGSIZE cleanly.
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
    EXPECT_EQ(transport.send(req, resp), -EMSGSIZE);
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
  std::string rc_base =
      (::access("/dev/shm", W_OK | X_OK) == 0) ? "/dev/shm" : "/tmp";
  std::string rc_root = rc_base + "/cd_b3_m14_rc_" + std::to_string(::getpid());
  std::filesystem::create_directories(rc_root);
  DEFER({
    std::error_code ec;
    std::filesystem::remove_all(rc_root, ec);
  });
  CloudDriveConfig cfg;
  cfg.provider = Provider::kBaidu;
  cfg.client_id = "cid";
  cfg.client_secret = "csec";
  cfg.refresh_token = "rt";
  cfg.access_token = "at";
  cfg.access_token_expiry = time(nullptr) + 3600;
  cfg.download_api = "official";
  cfg.read_cache = true;
  cfg.read_cache_dir = rc_root + "/rc";
  cfg.read_cache_max_bytes = 16ULL * 1024 * 1024;
  cfg.journal_min_free_bytes = 0;
  cfg.read_cache_block_size = 64ULL * 1024;
  cfg.read_cache_read_ahead = 0;
  cfg.journal_dir = rc_root + "/journal";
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

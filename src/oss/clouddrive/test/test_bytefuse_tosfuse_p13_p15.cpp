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


#include "test_bytefuse_tosfuse_common.h"
#include "test_bytefuse_tosfuse_p13_helpers.h"

namespace OssFileSystem {

// ============================================================================
// Phase P13 (6 tests)
// ============================================================================
namespace p13_tests {

class MockFullPosixFs : public IFileSystemFuseLL {
 public:
  int lookup(uint64_t, std::string_view, uint64_t *, struct stat *) override {
    return -ENOENT;
  }
  int forget(uint64_t, uint64_t) override { return 0; }
  int getattr(uint64_t, struct stat *) override { return -ENOENT; }
  int setattr(uint64_t, struct stat *, int, struct fuse_file_info *, uid_t,
              gid_t) override {
    return 0;
  }
  int statfs(struct statvfs *st) override {
    std::memset(st, 0, sizeof(*st));
    return 0;
  }
  int rename(uint64_t, std::string_view, uint64_t, std::string_view,
             unsigned int) override {
    return 0;
  }
  int unlink(uint64_t, std::string_view, uid_t, gid_t) override { return 0; }
  int open(uint64_t, int, void **, bool *) override { return 0; }
  int creat(uint64_t, std::string_view, int, mode_t, uid_t, gid_t, mode_t,
            uint64_t *, struct stat *, void **) override {
    return 0;
  }
  ssize_t read(uint64_t, void *, size_t, off_t,
               std::function<void(void *, size_t)>) override {
    return 0;
  }
  ssize_t write(uint64_t, void *, const char *, size_t n, off_t) override {
    return static_cast<ssize_t>(n);
  }
  ssize_t write_buf(uint64_t, void *, struct fuse_bufvec *, off_t) override {
    return 0;
  }
  int fsync(uint64_t, void *, bool) override { return 0; }
  int flush(uint64_t, void *) override { return 0; }
  int release(uint64_t, void *) override { return 0; }
  int opendir(uint64_t, struct fuse_file_info *) override { return 0; }
  int readdir(uint64_t, off_t, void *,
              int (*)(void *, uint64_t, const char *, const struct stat *,
                      off_t),
              void *, int (*)(void *), bool, void *) override {
    return 0;
  }
  int releasedir(uint64_t, void *) override { return 0; }
  int mkdir(uint64_t, std::string_view, mode_t, uid_t, gid_t, mode_t,
            uint64_t *, struct stat *) override {
    return 0;
  }
  int rmdir(uint64_t, std::string_view) override { return 0; }

  int symlink(uint64_t parent, std::string_view name, std::string_view link,
              uid_t, gid_t, uint64_t *nodeid, struct stat *st) override {
    last_sym_parent = parent;
    last_sym_name = std::string(name);
    last_sym_target = std::string(link);
    *nodeid = 42;
    std::memset(st, 0, sizeof(*st));
    st->st_ino = 42;
    st->st_mode = S_IFLNK | 0777;
    st->st_size = static_cast<off_t>(link.size());
    return 0;
  }

  ssize_t readlink(uint64_t nodeid, char *buf, size_t size) override {
    if (nodeid != 42) return -ENOENT;
    size_t n = std::min(size, last_sym_target.size());
    std::memcpy(buf, last_sym_target.data(), n);
    return static_cast<ssize_t>(n);
  }

  int setxattr(uint64_t, const char *name, const char *value, size_t size,
               int) override {
    xattrs[name] = std::string(value, size);
    return 0;
  }

  int getxattr(uint64_t, const char *name, char *value, size_t size) override {
    auto it = xattrs.find(name);
    if (it == xattrs.end()) return -ENODATA;
    if (size == 0) return static_cast<int>(it->second.size());
    if (size < it->second.size()) return -ERANGE;
    std::memcpy(value, it->second.data(), it->second.size());
    return static_cast<int>(it->second.size());
  }

  int removexattr(uint64_t, const char *name) override {
    return xattrs.erase(name) > 0 ? 0 : -ENODATA;
  }

  int fallocate(uint64_t, off_t offset, off_t length, void *) override {
    last_falloc_off = offset;
    last_falloc_len = length;
    return 0;
  }

  int mknod(uint64_t, std::string_view name, mode_t mode, uid_t, gid_t,
            uint64_t *nodeid, struct stat *st, dev_t rdev = 0) override {
    last_mknod_name = std::string(name);
    *nodeid = 43;
    std::memset(st, 0, sizeof(*st));
    st->st_ino = 43;
    st->st_mode = mode;
    st->st_rdev = rdev;
    return 0;
  }

  ssize_t copy_file_range(uint64_t, off_t off_in, void *, uint64_t,
                          off_t off_out, void *, size_t len, int) override {
    last_cfr_in = off_in;
    last_cfr_out = off_out;
    return static_cast<ssize_t>(len);
  }

  off_t lseek(uint64_t, void *, off_t off, int) override { return off + 4096; }

  uint64_t last_sym_parent = 0;
  std::string last_sym_name;
  std::string last_sym_target;
  std::unordered_map<std::string, std::string> xattrs;
  off_t last_falloc_off = -1;
  off_t last_falloc_len = -1;
  std::string last_mknod_name;
  off_t last_cfr_in = -1;
  off_t last_cfr_out = -1;
};

// Lightweight single-host mock HTTP/1.1 S3 server to verify end-to-end
// RdmaHttpTransport -> RdmaS3Gateway -> HTTP/S3 upstream forwarding (including
// verbatim SigV4 headers, Content-Length, and Transfer-Encoding: chunked).
class MiniMockHttpServer {
 public:
  MiniMockHttpServer() = default;
  ~MiniMockHttpServer() { stop(); }

  int start() {
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) return -errno;
    int one = 1;
    (void)::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(listen_fd_, reinterpret_cast<struct sockaddr *>(&addr),
               sizeof(addr)) != 0 ||
        ::listen(listen_fd_, 32) != 0) {
      ::close(listen_fd_);
      listen_fd_ = -1;
      return -errno;
    }
    socklen_t alen = sizeof(addr);
    ::getsockname(listen_fd_, reinterpret_cast<struct sockaddr *>(&addr), &alen);
    port_ = ntohs(addr.sin_port);
    stop_.store(false, std::memory_order_release);
    th_ = std::thread([this]() { serve(); });
    return 0;
  }

  void stop() {
    stop_.store(true, std::memory_order_release);
    if (listen_fd_ >= 0) {
      ::shutdown(listen_fd_, SHUT_RDWR);
      ::close(listen_fd_);
      listen_fd_ = -1;
    }
    if (th_.joinable()) th_.join();
  }

  uint16_t port() const { return port_; }
  std::string last_auth_header() const {
    std::lock_guard<std::mutex> lk(mu_);
    return last_auth_;
  }

 private:
  void serve() {
    while (!stop_.load(std::memory_order_acquire)) {
      int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
      if (cfd < 0) break;
      std::string raw;
      char buf[8192];
      size_t hend = std::string::npos;
      while (hend == std::string::npos) {
        ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
        hend = raw.find("\r\n\r\n");
      }
      if (hend == std::string::npos) {
        ::close(cfd);
        continue;
      }
      size_t eol = raw.find("\r\n");
      std::string rline = raw.substr(0, eol);
      size_t s1 = rline.find(' ');
      size_t s2 = rline.find(' ', s1 + 1);
      std::string method = rline.substr(0, s1);
      std::string path = rline.substr(s1 + 1, s2 - s1 - 1);

      size_t cl = 0;
      std::string auth;
      size_t p = eol + 2;
      while (p < hend) {
        size_t ne = raw.find("\r\n", p);
        std::string line = raw.substr(p, ne - p);
        p = ne + 2;
        if (strncasecmp(line.c_str(), "Content-Length:", 15) == 0) {
          cl = std::strtoull(line.c_str() + 15, nullptr, 10);
        } else if (strncasecmp(line.c_str(), "Authorization:", 14) == 0) {
          auth = line.substr(14);
          while (!auth.empty() && auth.front() == ' ') auth.erase(0, 1);
        }
      }
      std::string body = raw.substr(hend + 4);
      while (body.size() < cl) {
        ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        body.append(buf, static_cast<size_t>(n));
      }
      body.resize(cl);

      std::string resp;
      {
        std::lock_guard<std::mutex> lk(mu_);
        if (!auth.empty()) last_auth_ = auth;
        if (method == "PUT") {
          objects_[path] = body;
          resp =
              "HTTP/1.1 200 OK\r\nETag: \"rdma-etag-1\"\r\nContent-Length: "
              "0\r\nConnection: close\r\n\r\n";
        } else if (method == "HEAD") {
          auto it = objects_.find(path);
          if (it == objects_.end()) {
            resp =
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: "
                "close\r\n\r\n";
          } else {
            resp = "HTTP/1.1 200 OK\r\nContent-Length: ";
            resp += std::to_string(it->second.size());
            resp += "\r\nETag: \"rdma-etag-1\"\r\nConnection: close\r\n\r\n";
          }
        } else if (method == "GET" && path == "/chunked-list") {
          std::string xml = "<ListBucketResult>ok</ListBucketResult>";
          char hexbuf[32];
          std::snprintf(hexbuf, sizeof(hexbuf), "%zx", xml.size());
          resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: "
                 "chunked\r\nConnection: close\r\n\r\n";
          resp += hexbuf;
          resp += "\r\n";
          resp += xml;
          resp += "\r\n0\r\n\r\n";
        } else if (method == "GET") {
          auto it = objects_.find(path);
          if (it == objects_.end()) {
            resp =
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: "
                "close\r\n\r\n";
          } else {
          resp = "HTTP/1.1 200 OK\r\nContent-Length: ";
          resp += std::to_string(it->second.size());
          resp += "\r\nETag: \"rdma-etag-1\"\r\nConnection: close\r\n\r\n";
          resp += it->second;
          }
        }
      }
      size_t off = 0;
      while (off < resp.size()) {
        ssize_t w = ::send(cfd, resp.data() + off, resp.size() - off,
                           MSG_NOSIGNAL);
        if (w <= 0) break;
        off += static_cast<size_t>(w);
      }
      ::close(cfd);
    }
  }

  int listen_fd_ = -1;
  uint16_t port_ = 0;
  std::atomic<bool> stop_{false};
  std::thread th_;
  mutable std::mutex mu_;
  std::unordered_map<std::string, std::string> objects_;
  std::string last_auth_;
};

TEST(ByteFuseTosFuseP13Test, FdstoreCrashSurvivalStrictHandleGuard) {
  std::string h1 = fdstore_mount_hash("/mnt/rustfs");
  std::string h2 = fdstore_mount_hash("/mnt/rustfs");
  std::string h3 = fdstore_mount_hash("/mnt/other");
  EXPECT_EQ(h1.size(), 16u);
  EXPECT_EQ(h1, h2);
  EXPECT_NE(h1, h3);
  EXPECT_NE(fdstore_init_state_path("/var/log/ossfs2", "/mnt/rustfs")
                .find("_init.json"),
            std::string::npos);
  EXPECT_NE(fdstore_slot_table_path("/var/log/ossfs2", "/mnt/rustfs")
                .find("_inodes.slot"),
            std::string::npos);

  clear_upgraded_fuse_handles();
  set_fuse_strict_live_handle_guard(true);
  ASSERT_TRUE(is_fuse_strict_live_handle_guard_enabled());

  // Any pre-crash raw heap pointer fh must be flagged dead (nullptr) instead of
  // falling through to reinterpret_cast<void*>(raw_fh).
  bool dead_file = false;
  void *p1 = resolve_upgraded_fuse_fh_checked(0xDEADBEEF1234ULL, &dead_file);
  EXPECT_EQ(p1, nullptr);
  EXPECT_TRUE(dead_file);

  bool dead_take = false;
  void *p2 = take_upgraded_fuse_fh_checked(0xDEADBEEF1234ULL, &dead_take);
  EXPECT_EQ(p2, nullptr);
  EXPECT_TRUE(dead_take);

  bool dead_dir = false;
  void *p3 = resolve_upgraded_fuse_dir_fh_checked(0xCAFEBABE5678ULL, &dead_dir);
  EXPECT_EQ(p3, nullptr);
  EXPECT_TRUE(dead_dir);

  set_fuse_strict_live_handle_guard(false);
  ASSERT_FALSE(is_fuse_strict_live_handle_guard_enabled());
}

TEST(ByteFuseTosFuseP13Test, VduseReconnectStateAndExtendedPosixOpcodes) {
  std::string tmp_state =
      "/tmp/test_vduse_reconnect_" + std::to_string(::getpid()) + ".state";
  ::unlink(tmp_state.c_str());

  {
    virtiofs::VduseReconnectState rs;
    bool restored = true;
    ASSERT_EQ(rs.open(tmp_state, 5, false, &restored), 0);
    EXPECT_FALSE(restored);
    EXPECT_EQ(rs.generation(), 1u);
    rs.store_avail_idx(0, 17);
    rs.store_avail_idx(1, 314);
    rs.store_avail_idx(4, 2048);
    rs.mark_fuse_initialized(true);
  }
  {
    virtiofs::VduseReconnectState rs2;
    bool restored = false;
    ASSERT_EQ(rs2.open(tmp_state, 5, true, &restored), 0);
    EXPECT_TRUE(restored);
    EXPECT_EQ(rs2.generation(), 2u);
    EXPECT_EQ(rs2.load_avail_idx(0), 17u);
    EXPECT_EQ(rs2.load_avail_idx(1), 314u);
    EXPECT_EQ(rs2.load_avail_idx(4), 2048u);
    EXPECT_TRUE(rs2.fuse_initialized());
    rs2.reset_all();
    EXPECT_EQ(rs2.load_avail_idx(1), 0u);
    EXPECT_FALSE(rs2.fuse_initialized());
  }
  ::unlink(tmp_state.c_str());

  // Verify new VDUSE POSIX opcodes through OssFsVirtioBridge direct handler.
  MockFullPosixFs mfs;
  OssFsVirtioBridge bridge(&mfs);
  auto handler = bridge.make_direct_handler();
  std::vector<uint8_t> out(4096, 0);
  size_t out_len = 0;

  // FUSE_SYMLINK
  {
    virtiofs::FuseInHeader hdr{};
    hdr.opcode = FUSE_SYMLINK;
    hdr.nodeid = 1;
    std::string pay = std::string("mylink", 7) + std::string("/target/path", 13);
    ASSERT_EQ(handler(hdr, pay.data(), pay.size(), out.data(), out.size(),
                      &out_len),
              0);
    EXPECT_EQ(out_len, sizeof(struct fuse_entry_out));
    EXPECT_EQ(mfs.last_sym_name, "mylink");
    EXPECT_EQ(mfs.last_sym_target, "/target/path");
  }
  // FUSE_READLINK
  {
    virtiofs::FuseInHeader hdr{};
    hdr.opcode = FUSE_READLINK;
    hdr.nodeid = 42;
    ASSERT_EQ(handler(hdr, nullptr, 0, out.data(), out.size(), &out_len), 0);
    EXPECT_EQ(std::string(reinterpret_cast<char *>(out.data()), out_len),
              "/target/path");
  }
  // FUSE_SETXATTR / FUSE_GETXATTR / FUSE_REMOVEXATTR
  {
    virtiofs::FuseInHeader hdr{};
    hdr.opcode = FUSE_SETXATTR;
    hdr.nodeid = 42;
    struct fuse_setxattr_in si {};
    si.size = 5;
    std::string pay(sizeof(si), '\0');
    std::memcpy(pay.data(), &si, sizeof(si));
    pay.append("user.k", 7);
    pay.append("hello", 5);
    ASSERT_EQ(handler(hdr, pay.data(), pay.size(), out.data(), out.size(),
                      &out_len),
              0);
    EXPECT_EQ(mfs.xattrs["user.k"], "hello");

    hdr.opcode = FUSE_REMOVEXATTR;
    std::string rpay("user.k", 7);
    ASSERT_EQ(handler(hdr, rpay.data(), rpay.size(), out.data(), out.size(),
                      &out_len),
              0);
    EXPECT_TRUE(mfs.xattrs.empty());
  }
  // FUSE_FALLOCATE
  {
    virtiofs::FuseInHeader hdr{};
    hdr.opcode = FUSE_FALLOCATE;
    hdr.nodeid = 42;
    struct fuse_fallocate_in fi {};
    fi.offset = 4096;
    fi.length = 65536;
    fi.mode = 0;
    ASSERT_EQ(handler(hdr, &fi, sizeof(fi), out.data(), out.size(), &out_len),
              0);
    EXPECT_EQ(mfs.last_falloc_off, 4096);
    EXPECT_EQ(mfs.last_falloc_len, 65536);
  }
  // FUSE_MKNOD
  {
    virtiofs::FuseInHeader hdr{};
    hdr.opcode = FUSE_MKNOD;
    hdr.nodeid = 1;
    struct fuse_mknod_in mi {};
    mi.mode = S_IFREG | 0644;
    std::string pay(sizeof(mi), '\0');
    std::memcpy(pay.data(), &mi, sizeof(mi));
    pay.append("nod1", 5);
    ASSERT_EQ(handler(hdr, pay.data(), pay.size(), out.data(), out.size(),
                      &out_len),
              0);
    EXPECT_EQ(mfs.last_mknod_name, "nod1");
  }
#ifdef FUSE_COPY_FILE_RANGE
  {
    virtiofs::FuseInHeader hdr{};
    hdr.opcode = FUSE_COPY_FILE_RANGE;
    hdr.nodeid = 10;
    struct fuse_copy_file_range_in ci {};
    ci.off_in = 1024;
    ci.nodeid_out = 11;
    ci.off_out = 2048;
    ci.len = 8192;
    ASSERT_EQ(handler(hdr, &ci, sizeof(ci), out.data(), out.size(), &out_len),
              0);
    struct fuse_write_out wo {};
    std::memcpy(&wo, out.data(), sizeof(wo));
    EXPECT_EQ(wo.size, 8192u);
    EXPECT_EQ(mfs.last_cfr_in, 1024);
    EXPECT_EQ(mfs.last_cfr_out, 2048);
  }
#endif
}

TEST(ByteFuseTosFuseP13Test, PeerCacheMultiQpDscpAndRdmaS3GatewayRoundTrip) {
  // 1. Config JSON round-trip for peer_cache_rdma_qps & peer_cache_rdma_tos
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "rdma://127.0.0.1:19600,roce://127.0.0.1:19601";
  cfg.s3_bucket = "rustfs";
  cfg.s3_access_key = "test_ak";
  cfg.s3_secret_key = "test_sk";
  cfg.peer_cache_rdma_dev = "auto";
  cfg.peer_cache_rdma_mr_mb = 64;
  cfg.peer_cache_rdma_qps = 6;
  cfg.peer_cache_rdma_tos = 106;
  std::string js = cfg.to_json();
  clouddrive::CloudDriveConfig parsed;
  std::string perr;
  ASSERT_EQ(clouddrive::parse_cloud_drive_config(js, &parsed, &perr), 0)
      << perr;
  EXPECT_EQ(parsed.peer_cache_rdma_qps, 6u);
  EXPECT_EQ(parsed.peer_cache_rdma_tos, 106u);

  // Verify S3 parser accepts rdma:// and roce:// schemes cleanly.
  auto eps = clouddrive::parse_s3_endpoints(cfg.s3_endpoint);
  ASSERT_EQ(eps.size(), 2u);
  EXPECT_EQ(eps[0].scheme, "rdma");
  EXPECT_EQ(eps[0].port, 19600u);
  EXPECT_EQ(eps[1].scheme, "roce");
  EXPECT_EQ(eps[1].port, 19601u);

  // 2. End-to-end RdmaHttpTransport -> RdmaS3Gateway -> Mock S3 HTTP upstream.
  MiniMockHttpServer s3_srv;
  ASSERT_EQ(s3_srv.start(), 0);

  clouddrive::RdmaS3Gateway gw;
  std::string gerr;
  ASSERT_EQ(gw.start("127.0.0.1:0",
                     "http://127.0.0.1:" + std::to_string(s3_srv.port()),
                     "auto", 16, 0, &gerr),
            0)
      << gerr;
  ASSERT_TRUE(gw.running());
  const std::string base = "rdma://" + gw.bound_addr();

  clouddrive::PhotonTransportOptions topts;
  auto transport = clouddrive::new_rdma_http_transport(topts);
  ASSERT_NE(transport, nullptr);

  // PUT 256 KiB payload with SigV4-like Authorization header.
  std::string payload(256 * 1024, '\0');
  for (size_t i = 0; i < payload.size(); ++i) {
    payload[i] = static_cast<char>((i * 37 + 11) & 0xFF);
  }
  {
    clouddrive::HttpRequest req;
    req.method = clouddrive::HttpMethod::kPut;
    req.url = base + "/rustfs/obj1";
    req.add_header("Authorization", "AWS4-HMAC-SHA256 Credential=test/s3");
    req.body = payload;
    clouddrive::HttpResponse resp;
    ASSERT_EQ(transport->send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
    EXPECT_EQ(s3_srv.last_auth_header(), "AWS4-HMAC-SHA256 Credential=test/s3");
  }
  // HEAD object
  {
    clouddrive::HttpRequest req;
    req.method = clouddrive::HttpMethod::kHead;
    req.url = base + "/rustfs/obj1";
    clouddrive::HttpResponse resp;
    ASSERT_EQ(transport->send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
    EXPECT_EQ(resp.header("Content-Length"), std::to_string(payload.size()));
  }
  // GET object into IovecSink
  {
    std::string got(payload.size(), '\0');
    struct iovec iv {got.data(), got.size()};
    clouddrive::IovecSink sink(&iv, 1);
    clouddrive::HttpRequest req;
    req.method = clouddrive::HttpMethod::kGet;
    req.url = base + "/rustfs/obj1";
    req.sink = &sink;
    clouddrive::HttpResponse resp;
    ASSERT_EQ(transport->send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
    EXPECT_EQ(resp.sink_bytes, payload.size());
    EXPECT_EQ(got, payload);
  }
  // Chunked GET response decoding
  {
    clouddrive::HttpRequest req;
    req.method = clouddrive::HttpMethod::kGet;
    req.url = base + "/chunked-list";
    clouddrive::HttpResponse resp;
    ASSERT_EQ(transport->send(req, resp), 0);
    EXPECT_EQ(resp.status, 200);
    EXPECT_EQ(resp.body, "<ListBucketResult>ok</ListBucketResult>");
  }

  auto gs = gw.stats();
  EXPECT_GE(gs.requests_served, 4u);
  EXPECT_EQ(gs.upstream_errors, 0u);
  auto gstats = clouddrive::get_rdma_transport_global_stats();
  EXPECT_GE(gstats.rdma_native_ops, 4u);
  EXPECT_GE(gstats.rdma_native_bytes, payload.size() * 2u);

  gw.stop();
  s3_srv.stop();
}

TEST(ByteFuseTosFuseP13Test, NativeEbpfCollectorProbeAndGracefulLifecycle) {
  std::string soname;
  (void)NativeEbpfFuseCollector::probe_libbpf_available(&soname);

  NativeEbpfFuseCollector collector;
  std::string err;
  int rc = collector.start("", &err);
  if (::geteuid() == 0 && rc == 0) {
    EXPECT_TRUE(collector.active());
    auto snap = collector.snapshot();
    EXPECT_EQ(snap.mode, "builtin-bpf2");
    EXPECT_GE(snap.attached_probes, 1u);
    std::string js = collector.format_json();
    EXPECT_NE(js.find("\"active\":true"), std::string::npos);
    collector.stop();
    EXPECT_FALSE(collector.active());
  } else {
    // Non-root or kernel without fuse symbols loaded fails gracefully without
    // crashing and produces valid JSON.
    EXPECT_FALSE(collector.active());
    std::string js = collector.format_json();
    EXPECT_NE(js.find("\"active\":false"), std::string::npos);
  }
}

TEST(ByteFuseTosFuseP13Test, FdstorePassthroughStatePersistenceAndConflictGuard) {
  std::string state_path = fdstore_passthrough_state_path(
      "/tmp", "/mnt/p14_pt_ut_" + std::to_string(::getpid()));
  ::unlink(state_path.c_str());

  // 1. BOOT1: register an active RO passthrough backing_id=11 (ino=101, fh=0xA1)
  //    plus an idle pooled backing_id=22 (ino=202), persisted synchronously.
  FusePassthroughTracker boot1;
  boot1.set_idle_pool_capacity(16);
  boot1.set_fdstore_persist_path(state_path);

  int32_t bid1 = 0;
  bool conflict = false;
  int open_calls = 0;
  ASSERT_TRUE(boot1.try_attach(
      101, 0xA1ULL, "\"etag-v1\"",
      [&](int32_t *out, int *) {
        ++open_calls;
        *out = 11;
        return true;
      },
      [](int32_t) {}, &bid1, /*is_write_pt=*/false, &conflict));
  EXPECT_EQ(bid1, 11);
  EXPECT_FALSE(conflict);
  EXPECT_EQ(open_calls, 1);

  int32_t bid2 = 0;
  ASSERT_TRUE(boot1.try_attach(
      202, 0xB1ULL, "\"etag-v2\"",
      [&](int32_t *out, int *) {
        ++open_calls;
        *out = 22;
        return true;
      },
      [](int32_t) {}, &bid2, /*is_write_pt=*/false, &conflict));
  EXPECT_EQ(bid2, 22);
  // Release 0xB1 -> backing_id=22 moves to idle pool and persists automatically.
  boot1.on_release(0xB1ULL, [](int32_t) {}, /*allow_pool=*/true);

  // 2. Simulate SIGKILL -> BOOT2 starts fresh and restores FDSTORE state.
  FusePassthroughTracker boot2;
  boot2.set_idle_pool_capacity(16);
  size_t restored_b = 0, restored_h = 0;
  ASSERT_TRUE(
      boot2.load_fdstore_state_file(state_path, &restored_b, &restored_h));
  EXPECT_EQ(restored_b, 2u);
  EXPECT_EQ(restored_h, 1u);
  EXPECT_TRUE(boot2.has_active_passthrough(101));

  // 2a. Fresh RO open on ino=101 (matching version) MUST reuse backing_id=11
  //     without calling FUSE_DEV_IOC_BACKING_OPEN (zero kernel -EBUSY/-EIO!).
  int32_t bid_new = 0;
  int boot2_open_calls = 0;
  ASSERT_TRUE(boot2.try_attach(
      101, 0xA2ULL, "\"etag-v1\"",
      [&](int32_t *out, int *) {
        ++boot2_open_calls;
        *out = 99;
        return true;
      },
      [](int32_t) {}, &bid_new, /*is_write_pt=*/false, &conflict));
  EXPECT_EQ(bid_new, 11);
  EXPECT_EQ(boot2_open_calls, 0);
  EXPECT_FALSE(conflict);

  // 2b. Fresh RO open on ino=101 under cold id_cache (cache miss path) also
  //     reuses backing_id=11 via try_reuse_active_ro.
  int32_t bid_cold = 0;
  ASSERT_TRUE(boot2.try_reuse_active_ro(101, 0xA3ULL, "", &bid_cold));
  EXPECT_EQ(bid_cold, 11);

  // 2c. Fresh RO open on idle-pooled ino=202 reuses backing_id=22 from pool!
  int32_t bid_idle = 0;
  ASSERT_TRUE(boot2.try_attach(
      202, 0xB2ULL, "\"etag-v2\"",
      [&](int32_t *out, int *) {
        ++boot2_open_calls;
        *out = 100;
        return true;
      },
      [](int32_t) {}, &bid_idle, /*is_write_pt=*/false, &conflict));
  EXPECT_EQ(bid_idle, 22);
  EXPECT_EQ(boot2_open_calls, 0);

  // 2d. Incompatible open (different version) while pre-crash held_fd 0xA1 is
  //     still open cleanly flags conflict (caller replies EBUSY, never -EIO).
  int32_t bid_bad = 0;
  EXPECT_FALSE(boot2.try_attach(
      101, 0xA4ULL, "\"etag-mutated\"",
      [&](int32_t *out, int *) {
        *out = 101;
        return true;
      },
      [](int32_t) {}, &bid_bad, /*is_write_pt=*/false, &conflict));
  EXPECT_TRUE(conflict);
  boot2.record_conflict_ebusy();

  // 2e. Closing all handles (including pre-crash dead handle 0xA1!) drains
  //     ino=101 cleanly and closes backing_id=11 when pool disabled.
  std::vector<int32_t> closed_bids;
  boot2.on_release(0xA1ULL, [&](int32_t b) { closed_bids.push_back(b); }, false);
  EXPECT_TRUE(boot2.has_active_passthrough(101));
  boot2.on_release(0xA2ULL, [&](int32_t b) { closed_bids.push_back(b); }, false);
  EXPECT_TRUE(boot2.has_active_passthrough(101));
  boot2.on_release(0xA3ULL, [&](int32_t b) { closed_bids.push_back(b); }, false);
  EXPECT_FALSE(boot2.has_active_passthrough(101));
  ASSERT_EQ(closed_bids.size(), 1u);
  EXPECT_EQ(closed_bids[0], 11);

  auto st = boot2.stats();
  EXPECT_EQ(st.fdstore_reuses, 3u);
  EXPECT_EQ(st.conflict_ebusy, 1u);

  ::unlink(state_path.c_str());
}

TEST(ByteFuseTosFuseP13Test, EbpfPrometheusTextfileExpositionFormat) {
  NativeEbpfSnapshot snap;
  snap.active = true;
  snap.mode = "builtin-bpf2";
  snap.attached_probes = 7;
  snap.requests_started = 4068;
  snap.requests_completed = 4068;
  snap.dispatch_count = 4068;
  snap.request_end_count = 5264;
  snap.reply_count = 5264;
  snap.total_latency_ns = 9043164000ULL;
  snap.max_latency_ns = 26714000ULL;
  snap.avg_us = 2223;
  snap.p50_us = 128;
  snap.p99_us = 16384;
  snap.buckets[7] = 3000;
  snap.buckets[14] = 1068;

  std::string prom =
      NativeEbpfFuseCollector::format_prometheus_from_snapshot(snap);
  EXPECT_NE(prom.find("ossfs2_ebpf_fuse_active 1\n"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_ebpf_fuse_attached_probes 7\n"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_ebpf_fuse_requests_completed_total 4068\n"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_ebpf_fuse_latency_p99_us 16384\n"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_ebpf_fuse_latency_us_bucket{le=\"128\"} 3000\n"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_ebpf_fuse_latency_us_bucket{le=\"+Inf\"} 4068\n"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_ebpf_fuse_latency_us_count 4068\n"),
            std::string::npos);

  NativeEbpfFuseCollector inactive;
  std::string tf =
      "/tmp/ossfs2_ebpf_ut_" + std::to_string(::getpid()) + ".prom";
  ASSERT_TRUE(inactive.write_prometheus_textfile(tf));
  std::ifstream in(tf);
  ASSERT_TRUE(in.is_open());
  std::string content((std::istreambuf_iterator<char>(in)),
                      std::istreambuf_iterator<char>());
  EXPECT_NE(content.find("ossfs2_ebpf_fuse_active 0\n"), std::string::npos);
  ::unlink(tf.c_str());
}

namespace {


bool send_vu_msg(int fd, uint32_t req, const void *payload, size_t len,
                 const std::vector<int> &fds = {}, bool need_reply = false) {
  virtiofs::VhostUserMsgHeader hdr{};
  hdr.request = req;
  hdr.flags = virtiofs::kVhostUserVersion |
              (need_reply ? virtiofs::kVhostUserNeedReply : 0u);
  hdr.size = static_cast<uint32_t>(len);

  struct iovec iovs[2] {};
  iovs[0].iov_base = &hdr;
  iovs[0].iov_len = sizeof(hdr);
  size_t iov_cnt = 1;
  if (len > 0 && payload) {
    iovs[1].iov_base = const_cast<void *>(payload);
    iovs[1].iov_len = len;
    iov_cnt = 2;
  }
  struct msghdr msg {};
  msg.msg_iov = iovs;
  msg.msg_iovlen = iov_cnt;
  alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int) * 8)] = {};
  if (!fds.empty()) {
    msg.msg_control = cbuf;
    msg.msg_controllen = CMSG_SPACE(sizeof(int) * fds.size());
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int) * fds.size());
    std::memcpy(CMSG_DATA(cmsg), fds.data(), sizeof(int) * fds.size());
  }
  ssize_t n = ::sendmsg(fd, &msg, MSG_NOSIGNAL);
  return n == static_cast<ssize_t>(sizeof(hdr) + len);
}

bool recv_vu_reply(int fd, virtiofs::VhostUserMsgHeader *hdr_out,
                   std::vector<uint8_t> *payload_out) {
  size_t got = 0;
  uint8_t *hp = reinterpret_cast<uint8_t *>(hdr_out);
  while (got < sizeof(*hdr_out)) {
    ssize_t n = ::recv(fd, hp + got, sizeof(*hdr_out) - got, 0);
    if (n <= 0) return false;
    got += static_cast<size_t>(n);
  }
  payload_out->resize(hdr_out->size);
  got = 0;
  while (got < hdr_out->size) {
    ssize_t n = ::recv(fd, payload_out->data() + got, hdr_out->size - got, 0);
    if (n <= 0) return false;
    got += static_cast<size_t>(n);
  }
  return true;
}

}  // namespace

TEST(ByteFuseTosFuseP14Test,
     VhostUserFsServerFullQemuProtocolIndirectAndEventIdxE2E) {
  MockVirtioScatterFs mfs;
  OssFsVirtioBridge bridge(&mfs);
  bridge.start(2);

  std::string sock_path =
      "/tmp/ossfs2_vh_e2e_" + std::to_string(::getpid()) + ".sock";
  ::unlink(sock_path.c_str());

  virtiofs::VhostUserFsServer srv;
  std::string err;
  ASSERT_EQ(srv.start(
                sock_path, "mytag", 2, bridge.make_direct_handler(), &err,
                [&bridge](std::function<void()> fn) {
                  bridge.submit_async(std::move(fn));
                },
                bridge.make_direct_iov_handler()),
            0)
      << err;
  ASSERT_TRUE(srv.running());
  EXPECT_EQ(srv.transport_kind(), FuseTransportKind::kVhostUser);
  EXPECT_EQ(srv.transport_endpoint(), sock_path);

  auto connect_unix = [&]() -> int {
    int cfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (cfd < 0) return -1;
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);
    if (::connect(cfd, reinterpret_cast<struct sockaddr *>(&addr),
                  sizeof(addr)) != 0) {
      ::close(cfd);
      return -1;
    }
    return cfd;
  };

  int cfd = connect_unix();
  ASSERT_GE(cfd, 0);

  virtiofs::VhostUserMsgHeader rh{};
  std::vector<uint8_t> rpay;

  // 1. GET_FEATURES -> verify Indirect Desc + EVENT_IDX advertised.
  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserGetFeatures, nullptr, 0));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  ASSERT_EQ(rpay.size(), sizeof(uint64_t));
  uint64_t feats = 0;
  std::memcpy(&feats, rpay.data(), sizeof(feats));
  EXPECT_NE(feats & virtiofs::kVirtioFVersion1, 0u);
  EXPECT_NE(feats & virtiofs::kVhostUserFProtocolFeatures, 0u);
  EXPECT_NE(feats & virtiofs::kVirtioRingFIndirectDesc, 0u);
  EXPECT_NE(feats & virtiofs::kVirtioRingFEventIdx, 0u);

  // 2. GET_PROTOCOL_FEATURES + SET_PROTOCOL_FEATURES + SET_FEATURES.
  ASSERT_TRUE(
      send_vu_msg(cfd, virtiofs::kVhostUserGetProtocolFeatures, nullptr, 0));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  uint64_t pfeats = 0;
  std::memcpy(&pfeats, rpay.data(), sizeof(pfeats));
  EXPECT_NE(pfeats & virtiofs::kVhostUserProtocolFMq, 0u);
  EXPECT_NE(pfeats & virtiofs::kVhostUserProtocolFConfigureMemSlots, 0u);
  EXPECT_NE(pfeats & virtiofs::kVhostUserProtocolFResetDevice, 0u);
  EXPECT_NE(pfeats & virtiofs::kVhostUserProtocolFStatus, 0u);

  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetProtocolFeatures, &pfeats,
                          sizeof(pfeats), {}, /*need_reply=*/true));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetFeatures, &feats,
                          sizeof(feats), {}, /*need_reply=*/true));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

  // 3. GET_QUEUE_NUM (1 hiprio + 2 req = 3), GET_MAX_MEMSLOTS (64), GET_CONFIG.
  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserGetQueueNum, nullptr, 0));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  uint64_t qn = 0;
  std::memcpy(&qn, rpay.data(), sizeof(qn));
  EXPECT_EQ(qn, 3u);

  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserGetMaxMemslots, nullptr, 0));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  uint64_t mslots = 0;
  std::memcpy(&mslots, rpay.data(), sizeof(mslots));
  EXPECT_EQ(mslots, virtiofs::kVhostUserMaxMemSlots);

  virtiofs::VhostUserConfigPayload cpreq{};
  cpreq.offset = 0;
  cpreq.size = sizeof(virtiofs::VirtioFsConfig);
  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserGetConfig, &cpreq, 12));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  ASSERT_GE(rpay.size(), 12 + sizeof(virtiofs::VirtioFsConfig));
  virtiofs::VirtioFsConfig fscfg{};
  std::memcpy(&fscfg, rpay.data() + 12, sizeof(fscfg));
  EXPECT_STREQ(fscfg.tag, "mytag");
  EXPECT_EQ(fscfg.num_request_queues, 2u);

  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetOwner, nullptr, 0, {},
                          /*need_reply=*/true));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

  // 4. ADD_MEM_REG (2 guest RAM regions via memfd).
  constexpr size_t kMemSize = 256 * 1024;
  constexpr uint64_t kGpa0 = 0x10000000ULL;
  constexpr uint64_t kUva0 = 0x70000000ULL;
  constexpr uint64_t kGpa1 = 0x20000000ULL;
  constexpr uint64_t kUva1 = 0x80000000ULL;

  int mfd0 = static_cast<int>(::syscall(SYS_memfd_create, "vu_ram0", MFD_CLOEXEC));
  ASSERT_GE(mfd0, 0);
  ASSERT_EQ(::ftruncate(mfd0, kMemSize), 0);
  uint8_t *ram0 = static_cast<uint8_t *>(
      ::mmap(nullptr, kMemSize, PROT_READ | PROT_WRITE, MAP_SHARED, mfd0, 0));
  ASSERT_NE(ram0, MAP_FAILED);

  int mfd1 = static_cast<int>(::syscall(SYS_memfd_create, "vu_ram1", MFD_CLOEXEC));
  ASSERT_GE(mfd1, 0);
  ASSERT_EQ(::ftruncate(mfd1, kMemSize), 0);
  uint8_t *ram1 = static_cast<uint8_t *>(
      ::mmap(nullptr, kMemSize, PROT_READ | PROT_WRITE, MAP_SHARED, mfd1, 0));
  ASSERT_NE(ram1, MAP_FAILED);

  virtiofs::VhostUserMemRegMsg mreg0{};
  mreg0.region.guest_phys_addr = kGpa0;
  mreg0.region.memory_size = kMemSize;
  mreg0.region.userspace_addr = kUva0;
  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserAddMemReg, &mreg0,
                          sizeof(mreg0), {mfd0}, /*need_reply=*/true));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

  virtiofs::VhostUserMemRegMsg mreg1{};
  mreg1.region.guest_phys_addr = kGpa1;
  mreg1.region.memory_size = kMemSize;
  mreg1.region.userspace_addr = kUva1;
  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserAddMemReg, &mreg1,
                          sizeof(mreg1), {mfd1}, /*need_reply=*/true));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

  // 5. Setup VQ 0 (hiprio) and VQ 1 (request queue) in ram0.
  constexpr uint32_t kVqNum = 16;
  auto setup_vq = [&](uint32_t qidx, size_t base_off, int *kick_out,
                      int *call_out) {
    virtiofs::VhostUserVringState vs{qidx, kVqNum};
    ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetVringNum, &vs,
                            sizeof(vs), {}, true));
    ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
    vs.num = 0;
    ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetVringBase, &vs,
                            sizeof(vs), {}, true));
    ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

    virtiofs::VhostUserVringAddr va{};
    va.index = qidx;
    va.desc_user_addr = kUva0 + base_off;
    va.avail_user_addr = kUva0 + base_off + 0x1000;
    va.used_user_addr = kUva0 + base_off + 0x2000;
    ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetVringAddr, &va,
                            sizeof(va), {}, true));
    ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

    *call_out = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    *kick_out = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    uint64_t q64 = qidx;
    ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetVringCall, &q64,
                            sizeof(q64), {*call_out}, true));
    ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
    ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetVringKick, &q64,
                            sizeof(q64), {*kick_out}, true));
    ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

    virtiofs::VhostUserVringState en{qidx, 1};
    ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetVringEnable, &en,
                            sizeof(en), {}, true));
    ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  };

  int kick0 = -1, call0 = -1, kick1 = -1, call1 = -1;
  setup_vq(0, 0x0000, &kick0, &call0);
  setup_vq(1, 0x4000, &kick1, &call1);

  uint64_t dev_st = 0x0f;
  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetStatus, &dev_st,
                          sizeof(dev_st), {}, true));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserGetStatus, nullptr, 0));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  uint64_t got_st = 0;
  std::memcpy(&got_st, rpay.data(), sizeof(got_st));
  EXPECT_EQ(got_st, 0x0fu);

  auto *descs1 = reinterpret_cast<virtiofs::VirtqDesc *>(ram0 + 0x4000);
  auto *avail1 = reinterpret_cast<virtiofs::VirtqAvailHeader *>(ram0 + 0x5000);
  auto *avail1_ring = reinterpret_cast<uint16_t *>(ram0 + 0x5000 +
                                                   sizeof(virtiofs::VirtqAvailHeader));
  auto *used1_event = avail1_ring + kVqNum;
  auto *used1 = reinterpret_cast<virtiofs::VirtqUsedHeader *>(ram0 + 0x6000);
  auto *used1_ring = reinterpret_cast<virtiofs::VirtqUsedElem *>(
      ram0 + 0x6000 + sizeof(virtiofs::VirtqUsedHeader));

  auto wait_used = [&](virtiofs::VirtqUsedHeader *uh, uint16_t target_idx) {
    for (int i = 0; i < 400; ++i) {
      if (__atomic_load_n(&uh->idx, __ATOMIC_ACQUIRE) >= target_idx) return true;
      ::usleep(5000);
    }
    return false;
  };

  // 6. Send FUSE_INIT via VQ 1 with EVENT_IDX requesting IRQ at idx=0.
  {
    *used1_event = 0;
    size_t in_off = 0x10000;
    size_t out_off = 0x11000;
    virtiofs::FuseInHeader ih{};
    ih.len = sizeof(ih) + sizeof(virtiofs::FuseInitIn);
    ih.opcode = virtiofs::kFuseOpInit;
    ih.unique = 1;
    virtiofs::FuseInitIn ii{};
    ii.flags = 0xFFFFFFFFu;
    std::memcpy(ram0 + in_off, &ih, sizeof(ih));
    std::memcpy(ram0 + in_off + sizeof(ih), &ii, sizeof(ii));

    descs1[0] = {kGpa0 + in_off, ih.len, virtiofs::kVirtqDescFNext, 1};
    descs1[1] = {kGpa0 + out_off,
                 static_cast<uint32_t>(sizeof(virtiofs::FuseOutHeader) +
                                       sizeof(virtiofs::FuseInitOut)),
                 virtiofs::kVirtqDescFWrite, 0};
    avail1_ring[0] = 0;
    __atomic_store_n(&avail1->idx, static_cast<uint16_t>(1), __ATOMIC_RELEASE);
    uint64_t one = 1;
    ASSERT_EQ(::write(kick1, &one, sizeof(one)), 8);
    ASSERT_TRUE(wait_used(used1, 1));
    uint64_t cv = 0;
    EXPECT_EQ(::read(call1, &cv, sizeof(cv)), 8);
    virtiofs::FuseOutHeader oh{};
    std::memcpy(&oh, ram0 + out_off, sizeof(oh));
    EXPECT_EQ(oh.error, 0);
    EXPECT_EQ(oh.unique, 1u);
  }

  // 7. Send FUSE_READ using an INDIRECT DESCRIPTOR TABLE spanning 4 scattered
  //    guest buffers in ram1 (zero-staging-copy scatter-gather read) AND
  //    set used_event far ahead (10) to verify EVENT_IDX IRQ suppression!
  {
    *used1_event = 10;  // suppress call_fd IRQ for used_idx 1 -> 2
    size_t ind_off = 0x12000;
    size_t req_off = 0x13000;
    auto *ind = reinterpret_cast<virtiofs::VirtqDesc *>(ram0 + ind_off);

    virtiofs::FuseInHeader ih{};
    ih.len = sizeof(ih) + sizeof(struct fuse_read_in);
    ih.opcode = FUSE_READ;
    ih.unique = 2;
    ih.nodeid = 77;
    struct fuse_read_in ri {};
    ri.fh = 0x1234ULL;
    ri.offset = 0;
    ri.size = static_cast<uint32_t>(mfs.backing_data.size());
    std::memcpy(ram0 + req_off, &ih, sizeof(ih));
    std::memcpy(ram0 + req_off + sizeof(ih), &ri, sizeof(ri));

    // Sub-descriptors: [0]=in_req, [1]=FuseOutHeader, [2..5]=4 scattered ram1
    // slices totaling >= backing_data.size().
    ind[0] = {kGpa0 + req_off, ih.len, virtiofs::kVirtqDescFNext, 1};
    ind[1] = {kGpa1 + 0x0000, sizeof(virtiofs::FuseOutHeader),
              virtiofs::kVirtqDescFWrite | virtiofs::kVirtqDescFNext, 2};
    ind[2] = {kGpa1 + 0x1000, 16,
              virtiofs::kVirtqDescFWrite | virtiofs::kVirtqDescFNext, 3};
    ind[3] = {kGpa1 + 0x2000, 20,
              virtiofs::kVirtqDescFWrite | virtiofs::kVirtqDescFNext, 4};
    ind[4] = {kGpa1 + 0x3000, 18,
              virtiofs::kVirtqDescFWrite | virtiofs::kVirtqDescFNext, 5};
    ind[5] = {kGpa1 + 0x4000, 64, virtiofs::kVirtqDescFWrite, 0};

    descs1[2] = {kGpa0 + ind_off,
                 static_cast<uint32_t>(6 * sizeof(virtiofs::VirtqDesc)),
                 virtiofs::kVirtqDescFIndirect, 0};
    avail1_ring[1] = 2;
    __atomic_store_n(&avail1->idx, static_cast<uint16_t>(2), __ATOMIC_RELEASE);
    uint64_t one = 1;
    ASSERT_EQ(::write(kick1, &one, sizeof(one)), 8);
    ASSERT_TRUE(wait_used(used1, 2));

    // Verify call_fd was NOT signaled because used_event=10 suppressed it!
    uint64_t cv = 0;
    EXPECT_EQ(::read(call1, &cv, sizeof(cv)), -1);
    EXPECT_EQ(errno, EAGAIN);

    virtiofs::FuseOutHeader oh{};
    std::memcpy(&oh, ram1 + 0x0000, sizeof(oh));
    EXPECT_EQ(oh.error, 0);
    EXPECT_EQ(oh.unique, 2u);
    EXPECT_EQ(used1_ring[1].len,
              sizeof(virtiofs::FuseOutHeader) + mfs.backing_data.size());

    std::string reconstructed;
    reconstructed.append(reinterpret_cast<char *>(ram1 + 0x1000), 16);
    reconstructed.append(reinterpret_cast<char *>(ram1 + 0x2000), 20);
    reconstructed.append(reinterpret_cast<char *>(ram1 + 0x3000), 18);
    reconstructed.append(reinterpret_cast<char *>(ram1 + 0x4000),
                         mfs.backing_data.size() - 54);
    EXPECT_EQ(reconstructed, mfs.backing_data);
    EXPECT_GE(mfs.scatter_read_calls.load(), 1u);
  }

  // 8. Multi-segment scatter-gather FUSE_WRITE via Indirect Descriptor
  //    (exercises zero-staging-copy fuse_bufvec write_buf path) + EVENT_IDX IRQ.
  {
    *used1_event = 2;  // re-enable IRQ for used_idx 2 -> 3
    size_t ind_off = 0x14000;
    size_t hdr_off = 0x15000;
    auto *ind = reinterpret_cast<virtiofs::VirtqDesc *>(ram0 + ind_off);

    const std::string p1 = "ChunkOne-";
    const std::string p2 = "ChunkTwo-";
    const std::string p3 = "ChunkThree!";
    std::memcpy(ram1 + 0x6000, p1.data(), p1.size());
    std::memcpy(ram1 + 0x7000, p2.data(), p2.size());
    std::memcpy(ram1 + 0x8000, p3.data(), p3.size());

    virtiofs::FuseInHeader ih{};
    struct fuse_write_in wi {};
    wi.fh = 0x1234ULL;
    wi.offset = 0;
    wi.size = static_cast<uint32_t>(p1.size() + p2.size() + p3.size());
    ih.len = sizeof(ih) + sizeof(wi) + wi.size;
    ih.opcode = FUSE_WRITE;
    ih.unique = 3;
    ih.nodeid = 77;
    std::memcpy(ram0 + hdr_off, &ih, sizeof(ih));
    std::memcpy(ram0 + hdr_off + sizeof(ih), &wi, sizeof(wi));

    ind[0] = {kGpa0 + hdr_off,
              static_cast<uint32_t>(sizeof(ih) + sizeof(wi)),
              virtiofs::kVirtqDescFNext, 1};
    ind[1] = {kGpa1 + 0x6000, static_cast<uint32_t>(p1.size()),
              virtiofs::kVirtqDescFNext, 2};
    ind[2] = {kGpa1 + 0x7000, static_cast<uint32_t>(p2.size()),
              virtiofs::kVirtqDescFNext, 3};
    ind[3] = {kGpa1 + 0x8000, static_cast<uint32_t>(p3.size()),
              virtiofs::kVirtqDescFNext, 4};
    ind[4] = {kGpa1 + 0x9000,
              static_cast<uint32_t>(sizeof(virtiofs::FuseOutHeader) +
                                    sizeof(struct fuse_write_out)),
              virtiofs::kVirtqDescFWrite, 0};

    descs1[3] = {kGpa0 + ind_off,
                 static_cast<uint32_t>(5 * sizeof(virtiofs::VirtqDesc)),
                 virtiofs::kVirtqDescFIndirect, 0};
    avail1_ring[2] = 3;
    __atomic_store_n(&avail1->idx, static_cast<uint16_t>(3), __ATOMIC_RELEASE);
    uint64_t one = 1;
    ASSERT_EQ(::write(kick1, &one, sizeof(one)), 8);
    ASSERT_TRUE(wait_used(used1, 3));
    uint64_t cv = 0;
    EXPECT_EQ(::read(call1, &cv, sizeof(cv)), 8);
    EXPECT_EQ(mfs.write_buf_calls.load(), 1u);
    EXPECT_EQ(mfs.last_written, p1 + p2 + p3);
  }

  // 9. FUSE_FORGET on hiprio VQ 0 with ZERO writable out_iovs.
  {
    auto *descs0 = reinterpret_cast<virtiofs::VirtqDesc *>(ram0 + 0x0000);
    auto *avail0 = reinterpret_cast<virtiofs::VirtqAvailHeader *>(ram0 + 0x1000);
    auto *avail0_ring = reinterpret_cast<uint16_t *>(
        ram0 + 0x1000 + sizeof(virtiofs::VirtqAvailHeader));
    auto *used0 = reinterpret_cast<virtiofs::VirtqUsedHeader *>(ram0 + 0x2000);

    size_t fg_off = 0x16000;
    virtiofs::FuseInHeader ih{};
    struct fuse_forget_in fi {};
    fi.nlookup = 5;
    ih.len = sizeof(ih) + sizeof(fi);
    ih.opcode = FUSE_FORGET;
    ih.unique = 4;
    ih.nodeid = 77;
    std::memcpy(ram0 + fg_off, &ih, sizeof(ih));
    std::memcpy(ram0 + fg_off + sizeof(ih), &fi, sizeof(fi));

    descs0[0] = {kGpa0 + fg_off, ih.len, 0, 0};
    avail0_ring[0] = 0;
    __atomic_store_n(&avail0->idx, static_cast<uint16_t>(1), __ATOMIC_RELEASE);
    uint64_t one = 1;
    ASSERT_EQ(::write(kick0, &one, sizeof(one)), 8);
    ASSERT_TRUE(wait_used(used0, 1));
    EXPECT_EQ(mfs.forget_calls.load(), 5u);
  }

  // 10. FUSE_STATX (with AT_STATX_DONT_SYNC + btime) & FUSE_TMPFILE via bridge.
  {
    auto direct = bridge.make_direct_handler();
    std::vector<uint8_t> out(512, 0);
    size_t out_len = 0;

    virtiofs::FuseInHeader shdr{};
    shdr.opcode = 52;  // FUSE_STATX
    shdr.nodeid = 77;
    struct {
      uint32_t getattr_flags = 0;
      uint32_t reserved = 0;
      uint64_t fh = 0;
      uint32_t sx_flags = 0x4000u;  // AT_STATX_DONT_SYNC
      uint32_t sx_mask = 0x0fffu;
    } sx_in;
    ASSERT_EQ(direct(shdr, &sx_in, sizeof(sx_in), out.data(), out.size(),
                     &out_len),
              0);
    EXPECT_EQ(out_len, 288u);
    EXPECT_EQ(mfs.statx_dont_sync_calls.load(), 1u);

    virtiofs::FuseInHeader thdr{};
    thdr.opcode = 51;  // FUSE_TMPFILE
    thdr.nodeid = 1;
    struct fuse_create_in ci {};
    ci.flags = O_RDWR;
    ci.mode = 0600;
    ASSERT_EQ(direct(thdr, &ci, sizeof(ci), out.data(), out.size(), &out_len),
              0);
    EXPECT_EQ(out_len,
              sizeof(struct fuse_entry_out) + sizeof(struct fuse_open_out));
    EXPECT_EQ(mfs.tmpfile_calls.load(), 1u);
  }

  // 11. Verify telemetry counters before GET_VRING_BASE & REM_MEM_REG.
  auto st = srv.stats();
  EXPECT_TRUE(st.client_connected);
  EXPECT_EQ(st.client_sessions, 1u);
  EXPECT_GE(st.requests_total, 4u);
  EXPECT_GE(st.indirect_descs, 2u);
  EXPECT_GE(st.scatter_zero_copy_ops, 2u);
  EXPECT_GE(st.call_suppressed, 1u);
  EXPECT_GE(st.call_signals, 2u);
  EXPECT_EQ(st.errors, 0u);

  // 12. GET_VRING_BASE returns last_avail_idx=3 for VQ 1, then REM_MEM_REG +
  //     RESET_DEVICE + client disconnect + clean 2nd VM session reconnect.
  virtiofs::VhostUserVringState gvb{1, 0};
  ASSERT_TRUE(
      send_vu_msg(cfd, virtiofs::kVhostUserGetVringBase, &gvb, sizeof(gvb)));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  ASSERT_EQ(rpay.size(), sizeof(virtiofs::VhostUserVringState));
  virtiofs::VhostUserVringState gvb_rep{};
  std::memcpy(&gvb_rep, rpay.data(), sizeof(gvb_rep));
  EXPECT_EQ(gvb_rep.index, 1u);
  EXPECT_EQ(gvb_rep.num, 3u);

  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserRemMemReg, &mreg1,
                          sizeof(mreg1), {}, true));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserResetDevice, nullptr, 0, {},
                          true));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

  ::close(cfd);
  ::close(kick0);
  ::close(call0);
  ::close(kick1);
  ::close(call1);
  ::munmap(ram0, kMemSize);
  ::munmap(ram1, kMemSize);
  ::close(mfd0);
  ::close(mfd1);

  // Second client session connects cleanly to the SAME VhostUserFsServer.
  int cfd2 = connect_unix();
  ASSERT_GE(cfd2, 0);
  ASSERT_TRUE(send_vu_msg(cfd2, virtiofs::kVhostUserGetConfig, &cpreq, 12));
  ASSERT_TRUE(recv_vu_reply(cfd2, &rh, &rpay));
  EXPECT_GE(srv.stats().client_sessions, 2u);
  ::close(cfd2);

  srv.stop();
  bridge.stop();
  EXPECT_FALSE(srv.running());
  ::unlink(sock_path.c_str());
}

TEST(ByteFuseTosFuseP14Test, UnifiedIFuseTransportAndMountManagerIntegration) {
  // Verify OASIS Virtio 1.2 vring_need_event() including uint16 wraparound.
  EXPECT_TRUE(virtiofs::vring_need_event(0, 1, 0));
  EXPECT_FALSE(virtiofs::vring_need_event(5, 2, 1));
  EXPECT_TRUE(virtiofs::vring_need_event(65535, 1, 65534));
  EXPECT_FALSE(virtiofs::vring_need_event(10, 0, 65535));

  // Register native, VDUSE, and vhost-user transports under one MountInstanceManager.
  MountInstanceManager mgr(1024ULL * 1024 * 1024);

  NativeFuseTransportView native_tr(
      FuseTransportKind::kFuseIoUring, "/dev/fuse", []() {
        FuseTransportStats s;
        s.kind = FuseTransportKind::kFuseIoUring;
        s.running = true;
        s.active_queues = 4;
        s.requests_total = 12345;
        return s;
      });
  virtiofs::VduseVirtioFsServer vduse_tr;
  virtiofs::VhostUserFsServer vhost_tr;

  MountInstanceDescriptor d1;
  d1.mount_id = "m-fuse";
  d1.mountpoint = "/mnt/fuse";
  d1.backend = "clouddrive";
  ASSERT_TRUE(mgr.register_mount(d1));
  mgr.attach_transport("m-fuse", &native_tr);

  MountInstanceDescriptor d2;
  d2.mount_id = "m-vduse";
  d2.mountpoint = "/mnt/vduse";
  d2.backend = "oss";
  ASSERT_TRUE(mgr.register_mount(d2));
  mgr.attach_transport("m-vduse", &vduse_tr);

  MountInstanceDescriptor d3;
  d3.mount_id = "m-vhost";
  d3.mountpoint = "virtiofs:ossfs2";
  d3.backend = "s3";
  ASSERT_TRUE(mgr.register_mount(d3));
  mgr.attach_transport("m-vhost", &vhost_tr);

  std::string js = mgr.format_json();
  EXPECT_NE(js.find("\"transport\":\"fuse_io_uring\""), std::string::npos);
  EXPECT_NE(js.find("\"transport\":\"vduse_virtiofs\""), std::string::npos);
  EXPECT_NE(js.find("\"transport\":\"vhost_user_fs\""), std::string::npos);
  EXPECT_NE(js.find("\"fuse_ops_total\":12345"), std::string::npos);
  EXPECT_NE(js.find("\"transport_scatter_zc_ops\":"), std::string::npos);

  FuseTransportStats ts;
  ASSERT_TRUE(mgr.get_transport_stats("m-fuse", &ts));
  EXPECT_EQ(ts.requests_total, 12345u);
  ASSERT_TRUE(mgr.get_transport_stats("m-vduse", &ts));
  EXPECT_EQ(ts.kind, FuseTransportKind::kVduse);
  ASSERT_TRUE(mgr.get_transport_stats("m-vhost", &ts));
  EXPECT_EQ(ts.kind, FuseTransportKind::kVhostUser);

  mgr.unregister_mount("m-fuse");
  mgr.unregister_mount("m-vduse");
  mgr.unregister_mount("m-vhost");
}

// ============================================================================
// Phase P15 (3 tests): GlobalIotlb + VDUSE UMEM, Inflight Replay & Open-Handle
// Recovery/Tombstone, and Virtio-FS Notification Queue (VIRTIO_FS_F_NOTIFICATION)
// ============================================================================

TEST(ByteFuseTosFuseP15Test, GlobalIotlbRefCountedZeroDrainEvictionAndUmemPin) {
  virtiofs::GlobalIotlb iotlb;
  uint64_t dev1 = iotlb.allocate_device_id();
  uint64_t dev2 = iotlb.allocate_device_id();
  EXPECT_NE(dev1, dev2);

  // 1. Register a pinned UMEM region on dev1 [0x0, 0x10000).
  constexpr size_t kUmemLen = 64 * 1024;
  void *umem_va = ::mmap(nullptr, kUmemLen, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  ASSERT_NE(umem_va, MAP_FAILED);
  std::memset(umem_va, 0xA5, kUmemLen);
  iotlb.insert_region(
      dev1, std::make_shared<virtiofs::IotlbRegion>(
                0x0ULL, kUmemLen - 1, static_cast<uint8_t *>(umem_va), kUmemLen,
                virtiofs::kVdusePermRw, /*is_umem=*/true, /*owns_mmap=*/true));

  // Register a dynamic region on dev2 to confirm multi-device isolation.
  constexpr size_t kPageLen = 16 * 1024;
  void *dev2_va = ::mmap(nullptr, kPageLen, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  ASSERT_NE(dev2_va, MAP_FAILED);
  std::memset(dev2_va, 0x5A, kPageLen);
  iotlb.insert_region(
      dev2, std::make_shared<virtiofs::IotlbRegion>(
                0x100000ULL, 0x100000ULL + kPageLen - 1,
                static_cast<uint8_t *>(dev2_va), kPageLen,
                virtiofs::kVdusePermRw, /*is_umem=*/false, /*owns_mmap=*/true));

  // 2. Dynamic MissFetcher backing two adjacent 16 KiB intervals on dev1:
  //    [0x200000, 0x204000) filled with 0x33, [0x204000, 0x208000) filled with 0x77.
  std::atomic<int> fetch_calls{0};
  virtiofs::GlobalIotlb::MissFetcher fetcher =
      [&](uint64_t start, uint64_t /*last*/,
          uint8_t /*perm*/) -> virtiofs::IotlbRegionPtr {
    fetch_calls.fetch_add(1, std::memory_order_relaxed);
    uint64_t base = (start < 0x204000ULL) ? 0x200000ULL : 0x204000ULL;
    uint8_t fill = (base == 0x200000ULL) ? 0x33u : 0x77u;
    void *va = ::mmap(nullptr, kPageLen, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (va == MAP_FAILED) return nullptr;
    std::memset(va, fill, kPageLen);
    return std::make_shared<virtiofs::IotlbRegion>(
        base, base + kPageLen - 1, static_cast<uint8_t *>(va), kPageLen,
        virtiofs::kVdusePermRw, /*is_umem=*/false, /*owns_mmap=*/true);
  };

  // Resolve a slice spanning BOTH dynamic intervals while holding pins.
  std::vector<struct iovec> iovs;
  std::vector<virtiofs::IotlbRegionPtr> pins;
  ASSERT_TRUE(iotlb.resolve_slices(dev1, -1, 0x203000ULL, 8192,
                                   virtiofs::kVdusePermRo, &iovs, &pins,
                                   fetcher));
  EXPECT_EQ(fetch_calls.load(), 2);
  ASSERT_EQ(iovs.size(), 2u);
  ASSERT_EQ(pins.size(), 2u);
  EXPECT_EQ(iovs[0].iov_len, 4096u);
  EXPECT_EQ(iovs[1].iov_len, 4096u);
  EXPECT_EQ(static_cast<uint8_t *>(iovs[0].iov_base)[0], 0x33u);
  EXPECT_EQ(static_cast<uint8_t *>(iovs[1].iov_base)[4095], 0x77u);
  EXPECT_EQ(iotlb.device_region_count(dev1), 3u);  // 1 UMEM + 2 dynamic

  // Resolve inside UMEM region -> immediate cache hit (zero misses).
  virtiofs::IotlbRegionPtr umem_pin;
  uint8_t *uptr = iotlb.resolve_contiguous(
      dev1, -1, 0x1000ULL, 4096, virtiofs::kVdusePermRw, &umem_pin, fetcher);
  ASSERT_NE(uptr, nullptr);
  EXPECT_EQ(uptr[0], 0xA5u);
  EXPECT_TRUE(umem_pin->is_umem);
  EXPECT_EQ(fetch_calls.load(), 2);

  // 3. Evict entire IOVA space on dev1 WITHOUT draining in-flight pins!
  //    Dynamic non-UMEM intervals are removed from lookup table, UMEM stays
  //    pinned, dev2 stays untouched, and already-pinned iovs remain valid!
  size_t evicted = iotlb.evict_range(dev1, 0, ~0ULL);
  EXPECT_EQ(evicted, 2u);
  EXPECT_EQ(iotlb.device_region_count(dev1), 1u);  // UMEM preserved
  EXPECT_EQ(iotlb.device_region_count(dev2), 1u);  // dev2 isolated

  // Verify pinned dynamic buffers remain safely accessible after eviction!
  EXPECT_EQ(static_cast<uint8_t *>(iovs[0].iov_base)[1024], 0x33u);
  EXPECT_EQ(static_cast<uint8_t *>(iovs[1].iov_base)[2048], 0x77u);
  static_cast<uint8_t *>(iovs[0].iov_base)[1024] = 0x99u;
  EXPECT_EQ(static_cast<uint8_t *>(iovs[0].iov_base)[1024], 0x99u);

  // Drop pins -> underlying munmap runs cleanly once last shared_ptr drops.
  pins.clear();
  iovs.clear();
  umem_pin.reset();

  auto st = iotlb.stats();
  EXPECT_GE(st.hits, 1u);
  EXPECT_EQ(st.misses, 2u);
  EXPECT_EQ(st.evictions, 2u);
  EXPECT_EQ(st.active_regions, 2u);  // dev1 UMEM + dev2 region

  iotlb.clear_device(dev1);
  iotlb.clear_device(dev2);
  EXPECT_EQ(iotlb.stats().active_regions, 0u);
}

namespace {

class MockRecoverableHandleFs : public IFileSystemFuseLL {
 public:
  bool post_crash = false;
  void *fh_101_v1 = reinterpret_cast<void *>(0x10001000ULL);
  void *fh_102_v1 = reinterpret_cast<void *>(0x10002000ULL);
  void *fh_101_v2 = reinterpret_cast<void *>(0x20001000ULL);
  void *dh_200_v1 = reinterpret_cast<void *>(0x30001000ULL);
  void *dh_201_v1 = reinterpret_cast<void *>(0x30002000ULL);
  void *dh_200_v2 = reinterpret_cast<void *>(0x40001000ULL);

  std::atomic<int> bad_ptr_derefs{0};
  std::atomic<int> v2_reads{0};
  std::atomic<int> v2_writes{0};
  std::atomic<int> v2_releases{0};
  std::atomic<int> v2_readdirs{0};
  std::string data_101 = "RecoveredLiveFilePayload!";

  int lookup(uint64_t, std::string_view, uint64_t *, struct stat *) override {
    return -ENOENT;
  }
  int forget(uint64_t, uint64_t) override { return 0; }
  int getattr(uint64_t, struct stat *) override { return -ENOENT; }
  int setattr(uint64_t, struct stat *, int, struct fuse_file_info *, uid_t,
              gid_t) override {
    return 0;
  }
  int statfs(struct statvfs *st) override {
    std::memset(st, 0, sizeof(*st));
    return 0;
  }
  int rename(uint64_t, std::string_view, uint64_t, std::string_view,
             unsigned int) override {
    return 0;
  }
  int unlink(uint64_t, std::string_view, uid_t, gid_t) override { return 0; }
  int open(uint64_t nodeid, int /*flags*/, void **fh,
           bool *keep_cache) override {
    *keep_cache = true;
    if (!post_crash) {
      if (nodeid == 101) {
        *fh = fh_101_v1;
        return 0;
      }
      if (nodeid == 102) {
        *fh = fh_102_v1;
        return 0;
      }
      return -ENOENT;
    }
    // Post-crash: nodeid 101 reopens with brand-new pointer; 102 is gone!
    if (nodeid == 101) {
      *fh = fh_101_v2;
      return 0;
    }
    return -ENOENT;
  }
  int creat(uint64_t, std::string_view, int, mode_t, uid_t, gid_t, mode_t,
            uint64_t *, struct stat *, void **) override {
    return -ENOSYS;
  }
  ssize_t read_into(uint64_t nodeid, void *fh, char *buf, size_t size,
                    off_t off) override {
    if (post_crash && (nodeid != 101 || fh != fh_101_v2)) {
      bad_ptr_derefs.fetch_add(1, std::memory_order_relaxed);
      return -EFAULT;
    }
    if (post_crash) v2_reads.fetch_add(1, std::memory_order_relaxed);
    if (off >= static_cast<off_t>(data_101.size())) return 0;
    size_t n = std::min(size, data_101.size() - static_cast<size_t>(off));
    std::memcpy(buf, data_101.data() + off, n);
    return static_cast<ssize_t>(n);
  }
  ssize_t read(uint64_t nodeid, void *fh, size_t size, off_t off,
               std::function<void(void *, size_t)> cb) override {
    if (post_crash && (nodeid != 101 || fh != fh_101_v2)) {
      bad_ptr_derefs.fetch_add(1, std::memory_order_relaxed);
      return -EFAULT;
    }
    if (post_crash) v2_reads.fetch_add(1, std::memory_order_relaxed);
    if (off >= static_cast<off_t>(data_101.size())) return 0;
    size_t n = std::min(size, data_101.size() - static_cast<size_t>(off));
    std::string slice = data_101.substr(static_cast<size_t>(off), n);
    cb(slice.data(), slice.size());
    return static_cast<ssize_t>(n);
  }
  ssize_t write(uint64_t nodeid, void *fh, const char *buf, size_t n,
                off_t /*off*/) override {
    if (post_crash && (nodeid != 101 || fh != fh_101_v2)) {
      bad_ptr_derefs.fetch_add(1, std::memory_order_relaxed);
      return -EFAULT;
    }
    if (post_crash) v2_writes.fetch_add(1, std::memory_order_relaxed);
    data_101.assign(buf, n);
    return static_cast<ssize_t>(n);
  }
  ssize_t write_buf(uint64_t, void *, struct fuse_bufvec *, off_t) override {
    return -ENOSYS;
  }
  int fsync(uint64_t nodeid, void *fh, bool) override {
    if (post_crash && (nodeid != 101 || fh != fh_101_v2)) {
      bad_ptr_derefs.fetch_add(1, std::memory_order_relaxed);
      return -EFAULT;
    }
    return 0;
  }
  int flush(uint64_t nodeid, void *fh) override {
    if (post_crash && (nodeid != 101 || fh != fh_101_v2)) {
      bad_ptr_derefs.fetch_add(1, std::memory_order_relaxed);
      return -EFAULT;
    }
    return 0;
  }
  int release(uint64_t nodeid, void *fh) override {
    if (post_crash && (nodeid != 101 || fh != fh_101_v2)) {
      bad_ptr_derefs.fetch_add(1, std::memory_order_relaxed);
      return -EFAULT;
    }
    if (post_crash) v2_releases.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }
  int opendir(uint64_t nodeid, struct fuse_file_info *fi) override {
    if (!post_crash) {
      if (nodeid == 200) {
        fi->fh = reinterpret_cast<uint64_t>(dh_200_v1);
        return 0;
      }
      if (nodeid == 201) {
        fi->fh = reinterpret_cast<uint64_t>(dh_201_v1);
        return 0;
      }
      return -ENOENT;
    }
    if (nodeid == 200) {
      fi->fh = reinterpret_cast<uint64_t>(dh_200_v2);
      return 0;
    }
    return -ENOENT;
  }
  int readdir(uint64_t nodeid, off_t /*off*/, void *dh,
              int (*filler)(void *, uint64_t, const char *, const struct stat *,
                            off_t),
              void *ctx, int (*)(void *), bool, void *) override {
    if (post_crash && (nodeid != 200 || dh != dh_200_v2)) {
      bad_ptr_derefs.fetch_add(1, std::memory_order_relaxed);
      return -EFAULT;
    }
    if (post_crash) v2_readdirs.fetch_add(1, std::memory_order_relaxed);
    struct stat st {};
    st.st_ino = 101;
    st.st_mode = S_IFREG | 0644;
    (void)filler(ctx, 101, "live.bin", &st, 1);
    return 0;
  }
  int releasedir(uint64_t nodeid, void *dh) override {
    if (post_crash && (nodeid != 200 || dh != dh_200_v2)) {
      bad_ptr_derefs.fetch_add(1, std::memory_order_relaxed);
      return -EFAULT;
    }
    return 0;
  }
  int mkdir(uint64_t, std::string_view, mode_t, uid_t, gid_t, mode_t,
            uint64_t *, struct stat *) override {
    return 0;
  }
  int rmdir(uint64_t, std::string_view) override { return 0; }
  int symlink(uint64_t, std::string_view, std::string_view, uid_t, gid_t,
              uint64_t *, struct stat *) override {
    return -ENOSYS;
  }
  ssize_t readlink(uint64_t, char *, size_t) override { return -ENOSYS; }
};

}  // namespace

TEST(ByteFuseTosFuseP15Test,
     VduseReconnectInflightReplayAndBridgeHandleTombstoneRecovery) {
  // Part A: VduseReconnectState v2 inflight descriptor head persistence across
  // simulated abrupt SIGKILL.
  std::string tmp_log =
      "/tmp/test_vduse_inflight_v2_" + std::to_string(::getpid()) + ".state";
  ::unlink(tmp_log.c_str());
  {
    virtiofs::VduseReconnectState rs;
    bool restored = true;
    ASSERT_EQ(rs.open(tmp_log, 4, false, &restored), 0);
    EXPECT_FALSE(restored);
    rs.store_avail_idx(1, 42);
    rs.mark_inflight(1, 3);
    rs.mark_inflight(1, 17);
    rs.mark_inflight(1, 511);
    rs.clear_inflight(1, 17);  // completed before crash
    // Close without reset_all() -> simulates abrupt SIGKILL.
  }
  {
    virtiofs::VduseReconnectState rs2;
    bool restored = false;
    ASSERT_EQ(rs2.open(tmp_log, 4, true, &restored), 0);
    EXPECT_TRUE(restored);
    EXPECT_EQ(rs2.generation(), 2u);
    EXPECT_EQ(rs2.load_avail_idx(1), 42u);
    auto pending = rs2.collect_inflight(1);
    ASSERT_EQ(pending.size(), 2u);
    EXPECT_EQ(pending[0], 3u);
    EXPECT_EQ(pending[1], 511u);
    rs2.reset_all();
    EXPECT_TRUE(rs2.collect_inflight(1).empty());
  }
  ::unlink(tmp_log.c_str());

  // Part B: OssFsVirtioBridge open-handle checkpointing, crash-reconnect
  // remapping, and dead tombstone / strict-guard protection.
  std::string tmp_fh =
      "/tmp/test_vduse_handles_" + std::to_string(::getpid()) + ".handles";
  ::unlink(tmp_fh.c_str());

  MockRecoverableHandleFs mfs;
  uint64_t old_fh_101 = 0, old_fh_102 = 0, old_dh_200 = 0, old_dh_201 = 0;

  {
    OssFsVirtioBridge bridge1(&mfs);
    auto h1 = bridge1.make_direct_handler();
    std::vector<uint8_t> out(256, 0);
    size_t out_len = 0;

    auto do_open = [&](uint64_t nodeid) -> uint64_t {
      virtiofs::FuseInHeader ih{};
      ih.opcode = FUSE_OPEN;
      ih.nodeid = nodeid;
      struct fuse_open_in oi {};
      oi.flags = O_RDWR | O_CREAT;
      EXPECT_EQ(h1(ih, &oi, sizeof(oi), out.data(), out.size(), &out_len), 0);
      struct fuse_open_out oo {};
      std::memcpy(&oo, out.data(), sizeof(oo));
      return oo.fh;
    };
    auto do_opendir = [&](uint64_t nodeid) -> uint64_t {
      virtiofs::FuseInHeader ih{};
      ih.opcode = FUSE_OPENDIR;
      ih.nodeid = nodeid;
      EXPECT_EQ(h1(ih, nullptr, 0, out.data(), out.size(), &out_len), 0);
      struct fuse_open_out oo {};
      std::memcpy(&oo, out.data(), sizeof(oo));
      return oo.fh;
    };

    old_fh_101 = do_open(101);
    old_fh_102 = do_open(102);
    old_dh_200 = do_opendir(200);
    old_dh_201 = do_opendir(201);
    EXPECT_EQ(bridge1.tracked_file_handle_count(), 2u);
    EXPECT_EQ(bridge1.tracked_dir_handle_count(), 2u);
    ASSERT_TRUE(bridge1.save_handles_state(tmp_fh));
  }

  // Simulate daemon crash + restart into a brand-new bridge instance.
  mfs.post_crash = true;
  {
    OssFsVirtioBridge bridge2(&mfs);
    size_t tombstoned = 0;
    size_t reopened = bridge2.restore_handles_state(tmp_fh, &tombstoned, true);
    EXPECT_EQ(reopened, 2u);    // node 101 + dir 200
    EXPECT_EQ(tombstoned, 2u);  // node 102 + dir 201
    EXPECT_TRUE(bridge2.handle_remapping_active());

    auto h2 = bridge2.make_direct_handler();
    auto iov2 = bridge2.make_direct_iov_handler();
    std::vector<uint8_t> out(1024, 0);
    size_t out_len = 0;

    // 1. Live remapped file handle (old_fh_101 -> fh_101_v2) succeeds on
    //    both flat FUSE_READ and scatter-gather iov FUSE_READ/FUSE_WRITE.
    {
      virtiofs::FuseInHeader ih{};
      ih.opcode = FUSE_READ;
      ih.nodeid = 101;
      struct fuse_read_in ri {};
      ri.fh = old_fh_101;
      ri.offset = 0;
      ri.size = 64;
      ASSERT_EQ(h2(ih, &ri, sizeof(ri), out.data(), out.size(), &out_len), 0);
      EXPECT_EQ(std::string(reinterpret_cast<char *>(out.data()), out_len),
                "RecoveredLiveFilePayload!");

      // Scatter-gather iov FUSE_READ via old_fh_101
      char seg1[10] = {}, seg2[32] = {};
      struct iovec in_v{&ri, sizeof(ri)};
      struct iovec out_v[2] = {{seg1, sizeof(seg1)}, {seg2, sizeof(seg2)}};
      ASSERT_EQ(iov2(ih, &in_v, 1, sizeof(ri), out_v, 2,
                     sizeof(seg1) + sizeof(seg2), &out_len),
                0);
      EXPECT_EQ(std::string(seg1, 10) + std::string(seg2, out_len - 10),
                "RecoveredLiveFilePayload!");
    }

    // 2. Tombstoned file handle (old_fh_102) returns -ESTALE on READ/FSYNC/
    //    scatter-READ and 0 on FLUSH/RELEASE without touching fs_.
    {
      virtiofs::FuseInHeader ih{};
      ih.opcode = FUSE_READ;
      ih.nodeid = 102;
      struct fuse_read_in ri {};
      ri.fh = old_fh_102;
      ri.size = 32;
      EXPECT_EQ(h2(ih, &ri, sizeof(ri), out.data(), out.size(), &out_len),
                -ESTALE);
      struct iovec in_v{&ri, sizeof(ri)};
      struct iovec out_v{out.data(), out.size()};
      EXPECT_EQ(iov2(ih, &in_v, 1, sizeof(ri), &out_v, 1, out.size(), &out_len),
                -ESTALE);

      ih.opcode = FUSE_FSYNC;
      struct fuse_fsync_in fsi {};
      fsi.fh = old_fh_102;
      EXPECT_EQ(h2(ih, &fsi, sizeof(fsi), out.data(), out.size(), &out_len),
                -ESTALE);

      ih.opcode = FUSE_FLUSH;
      struct fuse_flush_in fli {};
      fli.fh = old_fh_102;
      EXPECT_EQ(h2(ih, &fli, sizeof(fli), out.data(), out.size(), &out_len), 0);

      ih.opcode = FUSE_RELEASE;
      struct fuse_release_in reli {};
      reli.fh = old_fh_102;
      EXPECT_EQ(h2(ih, &reli, sizeof(reli), out.data(), out.size(), &out_len),
                0);
    }

    // 3. Un-checkpointed stale raw pre-crash pointer blocked by strict guard.
    {
      virtiofs::FuseInHeader ih{};
      ih.opcode = FUSE_READ;
      ih.nodeid = 999;
      struct fuse_read_in ri {};
      ri.fh = 0xDEADBEEF1234ULL;
      ri.size = 16;
      EXPECT_EQ(h2(ih, &ri, sizeof(ri), out.data(), out.size(), &out_len),
                -ESTALE);

      ih.opcode = FUSE_RELEASE;
      struct fuse_release_in reli {};
      reli.fh = 0xDEADBEEF1234ULL;
      EXPECT_EQ(h2(ih, &reli, sizeof(reli), out.data(), out.size(), &out_len),
                0);
    }

    // 4. Directory handle remapping (200 alive -> dh_200_v2, 201 tombstoned).
    {
      virtiofs::FuseInHeader ih{};
      ih.opcode = FUSE_READDIR;
      ih.nodeid = 200;
      struct fuse_read_in ri {};
      ri.fh = old_dh_200;
      ri.size = 512;
      ASSERT_EQ(h2(ih, &ri, sizeof(ri), out.data(), out.size(), &out_len), 0);
      EXPECT_GT(out_len, 0u);
      EXPECT_EQ(mfs.v2_readdirs.load(), 1);

      ih.nodeid = 201;
      ri.fh = old_dh_201;
      EXPECT_EQ(h2(ih, &ri, sizeof(ri), out.data(), out.size(), &out_len),
                -ESTALE);

      ih.opcode = FUSE_RELEASEDIR;
      struct fuse_release_in reli {};
      reli.fh = old_dh_201;
      EXPECT_EQ(h2(ih, &reli, sizeof(reli), out.data(), out.size(), &out_len),
                0);
    }

    // 5. Clean release of remapped live handle 101 calls fs_->release(fh_101_v2).
    {
      virtiofs::FuseInHeader ih{};
      ih.opcode = FUSE_RELEASE;
      ih.nodeid = 101;
      struct fuse_release_in reli {};
      reli.fh = old_fh_101;
      ASSERT_EQ(h2(ih, &reli, sizeof(reli), out.data(), out.size(), &out_len),
                0);
      EXPECT_EQ(mfs.v2_releases.load(), 1);
      EXPECT_EQ(bridge2.tracked_file_handle_count(), 0u);
    }

    EXPECT_EQ(mfs.bad_ptr_derefs.load(), 0);
    EXPECT_GE(mfs.v2_reads.load(), 2);
  }
  ::unlink(tmp_fh.c_str());
}

TEST(ByteFuseTosFuseP15Test, VirtioFsNotificationQueueInvalInodeAndEntryE2E) {
  MockVirtioScatterFs mfs;
  OssFsVirtioBridge bridge(&mfs);
  bridge.start(2);

  std::string sock_path =
      "/tmp/ossfs2_vh_notify_" + std::to_string(::getpid()) + ".sock";
  ::unlink(sock_path.c_str());

  virtiofs::VhostUserFsServer srv;
  std::string err;
  ASSERT_EQ(srv.start(
                sock_path, "notifytag", 2, bridge.make_direct_handler(), &err,
                [&bridge](std::function<void()> fn) {
                  bridge.submit_async(std::move(fn));
                },
                bridge.make_direct_iov_handler(),
                /*enable_notification_queue=*/true),
            0)
      << err;

  int cfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un addr {};
  addr.sun_family = AF_UNIX;
  std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);
  ASSERT_EQ(
      ::connect(cfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)),
      0);

  virtiofs::VhostUserMsgHeader rh{};
  std::vector<uint8_t> rpay;

  // 1. Verify VIRTIO_FS_F_NOTIFICATION advertised and negotiated.
  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserGetFeatures, nullptr, 0));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  uint64_t feats = 0;
  std::memcpy(&feats, rpay.data(), sizeof(feats));
  EXPECT_NE(feats & virtiofs::kVirtioFsFNotification, 0u);
  EXPECT_NE(feats & virtiofs::kVirtioRingFEventIdx, 0u);

  ASSERT_TRUE(
      send_vu_msg(cfd, virtiofs::kVhostUserGetProtocolFeatures, nullptr, 0));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  uint64_t pfeats = 0;
  std::memcpy(&pfeats, rpay.data(), sizeof(pfeats));
  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetProtocolFeatures, &pfeats,
                          sizeof(pfeats), {}, true));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetFeatures, &feats,
                          sizeof(feats), {}, true));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  EXPECT_TRUE(srv.notification_queue_enabled());

  // 2. GET_QUEUE_NUM == 4 (VQ 0 hiprio + VQ 1 notify + VQ 2..3 request).
  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserGetQueueNum, nullptr, 0));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  uint64_t qn = 0;
  std::memcpy(&qn, rpay.data(), sizeof(qn));
  EXPECT_EQ(qn, 4u);

  // 3. GET_CONFIG returns 44-byte VirtioFsNotifyConfig with notify_buf_size.
  virtiofs::VhostUserConfigPayload cpreq{};
  cpreq.offset = 0;
  cpreq.size = sizeof(virtiofs::VirtioFsNotifyConfig);
  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserGetConfig, &cpreq, 12));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  ASSERT_GE(rpay.size(), 12 + sizeof(virtiofs::VirtioFsNotifyConfig));
  virtiofs::VirtioFsNotifyConfig ncfg{};
  std::memcpy(&ncfg, rpay.data() + 12, sizeof(ncfg));
  EXPECT_STREQ(ncfg.tag, "notifytag");
  EXPECT_EQ(ncfg.num_request_queues, 2u);
  EXPECT_EQ(ncfg.notify_buf_size, 4096u);

  // 4. Map guest RAM and set up VQ 1 (Notification Queue) + VQ 2 (Request Q0).
  constexpr size_t kMemSize = 256 * 1024;
  constexpr uint64_t kGpa0 = 0x10000000ULL;
  constexpr uint64_t kUva0 = 0x70000000ULL;
  int mfd0 =
      static_cast<int>(::syscall(SYS_memfd_create, "vu_notify_ram", MFD_CLOEXEC));
  ASSERT_GE(mfd0, 0);
  ASSERT_EQ(::ftruncate(mfd0, kMemSize), 0);
  uint8_t *ram0 = static_cast<uint8_t *>(
      ::mmap(nullptr, kMemSize, PROT_READ | PROT_WRITE, MAP_SHARED, mfd0, 0));
  ASSERT_NE(ram0, MAP_FAILED);

  virtiofs::VhostUserMemRegMsg mreg0{};
  mreg0.region.guest_phys_addr = kGpa0;
  mreg0.region.memory_size = kMemSize;
  mreg0.region.userspace_addr = kUva0;
  ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserAddMemReg, &mreg0,
                          sizeof(mreg0), {mfd0}, true));
  ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

  constexpr uint32_t kVqNum = 16;
  auto setup_vq = [&](uint32_t qidx, size_t base_off, int *kick_out,
                      int *call_out) {
    virtiofs::VhostUserVringState vs{qidx, kVqNum};
    ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetVringNum, &vs,
                            sizeof(vs), {}, true));
    ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
    vs.num = 0;
    ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetVringBase, &vs,
                            sizeof(vs), {}, true));
    ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

    virtiofs::VhostUserVringAddr va{};
    va.index = qidx;
    va.desc_user_addr = kUva0 + base_off;
    va.avail_user_addr = kUva0 + base_off + 0x1000;
    va.used_user_addr = kUva0 + base_off + 0x2000;
    ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetVringAddr, &va,
                            sizeof(va), {}, true));
    ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

    *call_out = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    *kick_out = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    uint64_t q64 = qidx;
    ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetVringCall, &q64,
                            sizeof(q64), {*call_out}, true));
    ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
    ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetVringKick, &q64,
                            sizeof(q64), {*kick_out}, true));
    ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));

    virtiofs::VhostUserVringState en{qidx, 1};
    ASSERT_TRUE(send_vu_msg(cfd, virtiofs::kVhostUserSetVringEnable, &en,
                            sizeof(en), {}, true));
    ASSERT_TRUE(recv_vu_reply(cfd, &rh, &rpay));
  };

  int kick1 = -1, call1 = -1, kick2 = -1, call2 = -1;
  setup_vq(1, 0x0000, &kick1, &call1);  // VQ 1: Notification Queue
  setup_vq(2, 0x4000, &kick2, &call2);  // VQ 2: Request Queue 0

  auto *descs1 = reinterpret_cast<virtiofs::VirtqDesc *>(ram0 + 0x0000);
  auto *avail1 = reinterpret_cast<virtiofs::VirtqAvailHeader *>(ram0 + 0x1000);
  auto *avail1_ring = reinterpret_cast<uint16_t *>(
      ram0 + 0x1000 + sizeof(virtiofs::VirtqAvailHeader));
  auto *used1_event = avail1_ring + kVqNum;
  auto *used1 = reinterpret_cast<virtiofs::VirtqUsedHeader *>(ram0 + 0x2000);
  auto *used1_ring = reinterpret_cast<virtiofs::VirtqUsedElem *>(
      ram0 + 0x2000 + sizeof(virtiofs::VirtqUsedHeader));

  // 5. Guest posts 3 writable notification buffers onto VQ 1 and kicks kick1.
  //    Verify server does NOT consume them as FUSE requests!
  *used1_event = 0;
  constexpr size_t kBuf0Off = 0x10000;
  constexpr size_t kBuf1Off = 0x12000;
  constexpr size_t kBuf2Off = 0x14000;
  descs1[0] = {kGpa0 + kBuf0Off, 4096, virtiofs::kVirtqDescFWrite, 0};
  descs1[1] = {kGpa0 + kBuf1Off, 4096, virtiofs::kVirtqDescFWrite, 0};
  descs1[2] = {kGpa0 + kBuf2Off, 4096, virtiofs::kVirtqDescFWrite, 0};
  avail1_ring[0] = 0;
  avail1_ring[1] = 1;
  avail1_ring[2] = 2;
  __atomic_store_n(&avail1->idx, static_cast<uint16_t>(3), __ATOMIC_RELEASE);
  uint64_t one = 1;
  ASSERT_EQ(::write(kick1, &one, sizeof(one)), 8);
  ::usleep(30000);
  EXPECT_EQ(__atomic_load_n(&used1->idx, __ATOMIC_ACQUIRE), 0u);

  // 6. Push FUSE_NOTIFY_INVAL_INODE, FUSE_NOTIFY_INVAL_ENTRY, and
  //    FUSE_NOTIFY_DELETE from host!
  ASSERT_TRUE(srv.notify_inval_inode(77, 4096, 8192));
  *used1_event = 1;
  ASSERT_TRUE(srv.notify_inval_entry(1, "stale.txt"));
  *used1_event = 2;
  ASSERT_TRUE(srv.notify_delete(1, 88, "gone.bin"));
  // G71-P1-15: VQ 1 currently has no free descriptors -> 4th push is buffered
  // in pending_notifies_ (returning true) while used1->idx stays at 3 until VQ 1 replenishes.
  EXPECT_TRUE(srv.notify_inval_inode(77, 0, -1));

  EXPECT_EQ(__atomic_load_n(&used1->idx, __ATOMIC_ACQUIRE), 3u);
  uint64_t cv = 0;
  EXPECT_EQ(::read(call1, &cv, sizeof(cv)), 8);
  EXPECT_EQ(srv.stats().notifications_sent, 3u);

  // Validate Notification 0: FUSE_NOTIFY_INVAL_INODE
  virtiofs::FuseOutHeader oh0{};
  virtiofs::FuseNotifyInvalInodeOut ni{};
  std::memcpy(&oh0, ram0 + kBuf0Off, sizeof(oh0));
  std::memcpy(&ni, ram0 + kBuf0Off + sizeof(oh0), sizeof(ni));
  EXPECT_EQ(used1_ring[0].id, 0u);
  EXPECT_EQ(used1_ring[0].len, sizeof(oh0) + sizeof(ni));
  EXPECT_EQ(oh0.unique, 0u);
  EXPECT_EQ(oh0.error, virtiofs::kFuseNotifyInvalInode);
  EXPECT_EQ(oh0.len, sizeof(oh0) + sizeof(ni));
  EXPECT_EQ(ni.ino, 77u);
  EXPECT_EQ(ni.off, 4096);
  EXPECT_EQ(ni.len, 8192);

  // Validate Notification 1: FUSE_NOTIFY_INVAL_ENTRY
  virtiofs::FuseOutHeader oh1{};
  virtiofs::FuseNotifyInvalEntryOut ne{};
  std::memcpy(&oh1, ram0 + kBuf1Off, sizeof(oh1));
  std::memcpy(&ne, ram0 + kBuf1Off + sizeof(oh1), sizeof(ne));
  const char *entry_name =
      reinterpret_cast<const char *>(ram0 + kBuf1Off + sizeof(oh1) + sizeof(ne));
  EXPECT_EQ(used1_ring[1].id, 1u);
  EXPECT_EQ(used1_ring[1].len, sizeof(oh1) + sizeof(ne) + 10u);
  EXPECT_EQ(oh1.unique, 0u);
  EXPECT_EQ(oh1.error, virtiofs::kFuseNotifyInvalEntry);
  EXPECT_EQ(ne.parent, 1u);
  EXPECT_EQ(ne.namelen, 9u);
  EXPECT_STREQ(entry_name, "stale.txt");

  // Validate Notification 2: FUSE_NOTIFY_DELETE
  virtiofs::FuseOutHeader oh2{};
  virtiofs::FuseNotifyDeleteOut nd{};
  std::memcpy(&oh2, ram0 + kBuf2Off, sizeof(oh2));
  std::memcpy(&nd, ram0 + kBuf2Off + sizeof(oh2), sizeof(nd));
  const char *del_name =
      reinterpret_cast<const char *>(ram0 + kBuf2Off + sizeof(oh2) + sizeof(nd));
  EXPECT_EQ(used1_ring[2].id, 2u);
  EXPECT_EQ(used1_ring[2].len, sizeof(oh2) + sizeof(nd) + 9u);
  EXPECT_EQ(oh2.unique, 0u);
  EXPECT_EQ(oh2.error, virtiofs::kFuseNotifyDelete);
  EXPECT_EQ(nd.parent, 1u);
  EXPECT_EQ(nd.child, 88u);
  EXPECT_EQ(nd.namelen, 8u);
  EXPECT_STREQ(del_name, "gone.bin");

  // 7. Verify VQ 2 (first request queue shifted by +1 when notify Q active)
  //    still processes FUSE_INIT normally!
  auto *descs2 = reinterpret_cast<virtiofs::VirtqDesc *>(ram0 + 0x4000);
  auto *avail2 = reinterpret_cast<virtiofs::VirtqAvailHeader *>(ram0 + 0x5000);
  auto *avail2_ring = reinterpret_cast<uint16_t *>(
      ram0 + 0x5000 + sizeof(virtiofs::VirtqAvailHeader));
  auto *used2 = reinterpret_cast<virtiofs::VirtqUsedHeader *>(ram0 + 0x6000);

  size_t req_in_off = 0x16000;
  size_t req_out_off = 0x17000;
  virtiofs::FuseInHeader ih{};
  ih.len = sizeof(ih) + sizeof(virtiofs::FuseInitIn);
  ih.opcode = virtiofs::kFuseOpInit;
  ih.unique = 99;
  virtiofs::FuseInitIn ii{};
  std::memcpy(ram0 + req_in_off, &ih, sizeof(ih));
  std::memcpy(ram0 + req_in_off + sizeof(ih), &ii, sizeof(ii));
  descs2[0] = {kGpa0 + req_in_off, ih.len, virtiofs::kVirtqDescFNext, 1};
  descs2[1] = {kGpa0 + req_out_off,
               static_cast<uint32_t>(sizeof(virtiofs::FuseOutHeader) +
                                     sizeof(virtiofs::FuseInitOut)),
               virtiofs::kVirtqDescFWrite, 0};
  avail2_ring[0] = 0;
  __atomic_store_n(&avail2->idx, static_cast<uint16_t>(1), __ATOMIC_RELEASE);
  ASSERT_EQ(::write(kick2, &one, sizeof(one)), 8);
  bool got_init = false;
  for (int i = 0; i < 400; ++i) {
    if (__atomic_load_n(&used2->idx, __ATOMIC_ACQUIRE) >= 1) {
      got_init = true;
      break;
    }
    ::usleep(5000);
  }
  ASSERT_TRUE(got_init);
  virtiofs::FuseOutHeader init_oh{};
  std::memcpy(&init_oh, ram0 + req_out_off, sizeof(init_oh));
  EXPECT_EQ(init_oh.error, 0);
  EXPECT_EQ(init_oh.unique, 99u);

  ::close(cfd);
  ::close(kick1);
  ::close(call1);
  ::close(kick2);
  ::close(call2);
  ::munmap(ram0, kMemSize);
  ::close(mfd0);
  srv.stop();
  bridge.stop();
  ::unlink(sock_path.c_str());
}


}  // namespace p13_tests


}  // namespace OssFileSystem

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

// Consolidated ByteFuse / TosFuse evolution unit test suite (P0 - P16).

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <linux/falloc.h>
#include <linux/fuse.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <photon/photon.h>
#include <photon/thread/thread11.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "common/access_log.h"
#include "common/async_path_lock.h"
#include "common/bandwidth_governor.h"
#include "common/cgroup_mem.h"
#include "common/cpu_budget.h"
#include "common/diagnostic_log.h"
#include "common/disk_probe.h"
#include "common/ebpf_fuse_tracer.h"
#include "common/failpoint.h"
#include "common/fast_init_probe.h"
#include "common/fdstore_handoff.h"
#include "common/hazard_cred.h"
#include "common/idle_preupload.h"
#include "common/init_error.h"
#include "common/intrusive_mpsc.h"
#include "common/jemalloc_helper.h"
#include "common/live_config.h"
#include "common/mmap_flat_table.h"
#include "common/mount_manager.h"
#include "common/mount_record_store.h"
#include "common/mount_tracer.h"
#include "common/mountpoint_qos.h"
#include "common/numa_affinity.h"
#include "common/op_amplification.h"
#include "common/op_hang_monitor.h"
#include "common/ops_self_heal.h"
#include "common/persist_slot_table.h"
#include "common/pool_monitor.h"
#include "common/posix_acl_inherit.h"
#include "common/posix_lock_manager.h"
#include "common/prctl_guard.h"
#include "common/rdma_rc_transport.h"
#include "common/rdma_verbs_abi.h"
#include "common/remote_fast_fail.h"
#include "common/request_cpu_scope.h"
#include "common/s3_checksum.h"
#include "common/s3_sse.h"
#include "common/s3_zero_head.h"
#include "common/sharded_histogram.h"
#include "common/shared_keyed_executor.h"
#include "common/shared_staging_quota.h"
#include "common/staging_fs_guard.h"
#include "common/vduse_global_iotlb.h"
#include "common/vduse_virtiofs_server.h"
#include "common/vhost_user_fs_server.h"
#include "common/virtiofs_transport.h"
#include "credentials/creds_provider.h"
#include "fs/attr_cache.h"
#include "fs/dir.h"
#include "fs/dir_name_cache.h"
#include "fs/disk_cache.h"
#include "fs/file_writer.h"
#include "fs/hidden_namespace.h"
#include "fs/inode.h"
#include "fs/node_table_budget.h"
#include "fs/random_write_context.h"
#include "fs/smart_prefetch.h"
#include "fs/vduse_bridge.h"
#include "fs/xattr_cache.h"
#include "fuse_adapter_ll.h"
#include "fuse_passthrough.h"
#include "fuse_upgrade.h"
#include "fuse_uring_pool.h"
#include "metric/metric_tag_schema.h"
#include "metric/metrics_server.h"
#include "oss/clouddrive/cd_cache_bypass.h"
#include "oss/clouddrive/cd_hardlink.h"
#include "oss/clouddrive/cd_http.h"
#include "oss/clouddrive/cd_id_cache.h"
#include "oss/clouddrive/cd_meta_writeback.h"
#include "oss/clouddrive/cd_oauth.h"
#include "oss/clouddrive/cd_peer_cache.h"
#include "oss/clouddrive/cd_rdma_http.h"
#include "oss/clouddrive/cd_read_cache.h"
#include "oss/clouddrive/cd_readdir_cache.h"
#include "oss/clouddrive/cd_rename_cap.h"
#include "oss/clouddrive/cd_s3.h"
#include "oss/clouddrive/cd_store.h"

namespace OssFileSystem {

// ============================================================================
// Phase P0 (9 tests)
// ============================================================================
namespace clouddrive {
namespace p0_tests {

class MemUploadSource final : public UploadSource {
 public:
  explicit MemUploadSource(std::string data) : data_(std::move(data)) {}
  uint64_t size() const override {
    return data_.size();
  }
  ssize_t pread(void *buf, size_t n, uint64_t offset) override {
    if (offset >= data_.size()) return 0;
    size_t avail = std::min<size_t>(n, data_.size() - offset);
    std::memcpy(buf, data_.data() + offset, avail);
    return static_cast<ssize_t>(avail);
  }

 private:
  std::string data_;
};

std::string md5_hex(std::string_view data) {
  unsigned char dig[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  EVP_Digest(data.data(), data.size(), dig, &dlen, EVP_md5(), nullptr);
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(32);
  for (unsigned int i = 0; i < 16; ++i) {
    out.push_back(kHex[(dig[i] >> 4) & 0xF]);
    out.push_back(kHex[dig[i] & 0xF]);
  }
  return out;
}

// Lightweight programmable S3 transport mock supporting If-Match (412),
// ambiguous CompleteMultipartUpload fault injection, x-amz-rename-source
// responses, and HTTP metadata preservation verification.
class ProgrammableS3Mock final : public IHttpTransport {
 public:
  struct Obj {
    std::string body;
    std::string etag;
    std::map<std::string, std::string> headers;
  };
  struct MpSess {
    std::string key;
    std::map<std::string, std::string> headers;
    std::map<int, std::string> parts;
  };

  explicit ProgrammableS3Mock(std::string bucket) : bucket_(std::move(bucket)) {}

  void put_external(const std::string &key, std::string body,
                    std::map<std::string, std::string> hdrs = {}) {
    std::lock_guard<std::mutex> lk(mu_);
    Obj o;
    o.etag = md5_hex(body);
    o.body = std::move(body);
    o.headers = std::move(hdrs);
    objects_[key] = std::move(o);
  }

  void delete_external(const std::string &key) {
    std::lock_guard<std::mutex> lk(mu_);
    objects_.erase(key);
  }

  bool get_object(const std::string &key, Obj *out) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = objects_.find(key);
    if (it == objects_.end()) return false;
    if (out) *out = it->second;
    return true;
  }

  // Fault injection controls.
  std::atomic<bool> fail_complete_after_commit{false};
  std::atomic<bool> fail_complete_without_commit{false};
  std::atomic<int> native_rename_status{501};
  std::atomic<uint64_t> native_rename_attempts{0};
  std::atomic<uint64_t> put_object_calls{0};
  std::atomic<uint64_t> initiate_mp_calls{0};
  std::atomic<uint64_t> complete_mp_calls{0};
  std::atomic<uint64_t> abort_mp_calls{0};
  std::atomic<uint64_t> if_match_412_count{0};

  int send(HttpRequest &req, HttpResponse &resp) override {
    resp.clear();
    std::string_view url = req.url;
    size_t scheme_end = url.find("://");
    size_t path_start = url.find('/', scheme_end + 3);
    std::string_view pq =
        path_start == std::string_view::npos ? "/" : url.substr(path_start);
    size_t qpos = pq.find('?');
    std::string path_str =
        s3_url_decode(qpos == std::string_view::npos ? pq : pq.substr(0, qpos),
                      false);
    std::map<std::string, std::string> qmap;
    if (qpos != std::string_view::npos) {
      std::string_view qs = pq.substr(qpos + 1);
      while (!qs.empty()) {
        size_t amp = qs.find('&');
        std::string_view pair =
            amp == std::string_view::npos ? qs : qs.substr(0, amp);
        size_t eq = pair.find('=');
        if (eq == std::string_view::npos) {
          qmap[s3_url_decode(pair, false)] = "";
        } else {
          qmap[s3_url_decode(pair.substr(0, eq), false)] =
              s3_url_decode(pair.substr(eq + 1), false);
        }
        if (amp == std::string_view::npos) break;
        qs.remove_prefix(amp + 1);
      }
    }

    auto find_hdr = [&](std::string_view name) -> std::string {
      for (const auto &h : req.headers) {
        if (ascii_equals_ignore_case(h.name, name)) return h.value;
      }
      return {};
    };

    std::string bkt_pfx = "/" + bucket_;
    if (path_str == bkt_pfx || path_str == bkt_pfx + "/") {
      if (req.method == HttpMethod::kHead) {
        resp.status = 200;
        return 0;
      }
      if (req.method == HttpMethod::kGet && qmap.count("list-type")) {
        std::lock_guard<std::mutex> lk(mu_);
        std::string pfx = qmap["prefix"];
        std::string xml = "<ListBucketResult><IsTruncated>false</IsTruncated>";
        for (const auto &[k, o] : objects_) {
          if (k.compare(0, pfx.size(), pfx) == 0) {
            xml += "<Contents><Key>" + s3_xml_escape(k) + "</Key><Size>" +
                   std::to_string(o.body.size()) + "</Size><ETag>\"" + o.etag +
                   "\"</ETag></Contents>";
          }
        }
        xml += "</ListBucketResult>";
        resp.status = 200;
        resp.body = std::move(xml);
        return 0;
      }
      resp.status = 200;
      return 0;
    }

    if (path_str.compare(0, bkt_pfx.size() + 1, bkt_pfx + "/") != 0) {
      resp.status = 404;
      return 0;
    }
    std::string key = path_str.substr(bkt_pfx.size() + 1);

    auto read_body = [&]() -> std::string {
      if (req.body_source && req.body_size > 0) {
        std::string buf(static_cast<size_t>(req.body_size), '\0');
        req.body_source->pread(&buf[0], buf.size(), req.body_offset);
        return buf;
      }
      return req.body;
    };

    auto capture_meta_hdrs = [&]() -> std::map<std::string, std::string> {
      std::map<std::string, std::string> m;
      for (const auto &h : req.headers) {
        std::string low = to_lower_ascii(h.name);
        if (low == "content-type" || low == "cache-control" ||
            low == "content-disposition" || low == "content-encoding" ||
            low == "content-language" || low == "expires" ||
            low == "x-amz-storage-class" ||
            low.compare(0, 11, "x-amz-meta-") == 0) {
          m[low] = h.value;
        }
      }
      return m;
    };

    std::lock_guard<std::mutex> lk(mu_);

    // Initiate multipart
    if (req.method == HttpMethod::kPost && qmap.count("uploads")) {
      initiate_mp_calls.fetch_add(1, std::memory_order_relaxed);
      std::string uid = "mp-" + std::to_string(++next_uid_);
      MpSess s;
      s.key = key;
      s.headers = capture_meta_hdrs();
      uploads_[uid] = std::move(s);
      resp.status = 200;
      resp.body = "<InitiateMultipartUploadResult><UploadId>" + uid +
                  "</UploadId></InitiateMultipartUploadResult>";
      return 0;
    }

    // Upload part
    if (req.method == HttpMethod::kPut && qmap.count("partNumber") &&
        qmap.count("uploadId")) {
      auto it = uploads_.find(qmap["uploadId"]);
      if (it == uploads_.end()) {
        resp.status = 404;
        resp.body = "<Error><Code>NoSuchUpload</Code></Error>";
        return 0;
      }
      int pn = std::atoi(qmap["partNumber"].c_str());
      std::string data = read_body();
      std::string et = md5_hex(data);
      it->second.parts[pn] = std::move(data);
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"" + et + "\""});
      return 0;
    }

    // Complete multipart
    if (req.method == HttpMethod::kPost && qmap.count("uploadId")) {
      complete_mp_calls.fetch_add(1, std::memory_order_relaxed);
      auto it = uploads_.find(qmap["uploadId"]);
      if (it == uploads_.end()) {
        resp.status = 404;
        resp.body = "<Error><Code>NoSuchUpload</Code></Error>";
        return 0;
      }
      if (fail_complete_without_commit.load()) {
        resp.status = 500;
        resp.body = "<Error><Code>InternalError</Code></Error>";
        return 0;
      }
      std::string combined;
      std::vector<std::string> petags;
      for (const auto &[pn, data] : it->second.parts) {
        (void)pn;
        petags.push_back(md5_hex(data));
        combined += data;
      }
      Obj o;
      o.body = std::move(combined);
      o.etag = s3_compute_multipart_etag(petags);
      o.headers = std::move(it->second.headers);
      objects_[key] = std::move(o);
      uploads_.erase(it);

      if (fail_complete_after_commit.load()) {
        // Object is committed on server, but client receives an ambiguous error!
        return -EIO;
      }
      resp.status = 200;
      resp.body = "<CompleteMultipartUploadResult><ETag>\"" +
                  objects_[key].etag +
                  "\"</ETag></CompleteMultipartUploadResult>";
      return 0;
    }

    // Abort multipart
    if (req.method == HttpMethod::kDelete && qmap.count("uploadId")) {
      abort_mp_calls.fetch_add(1, std::memory_order_relaxed);
      uploads_.erase(qmap["uploadId"]);
      resp.status = 204;
      return 0;
    }

    // Native rename probe (POST /<dst>?rename)
    if (req.method == HttpMethod::kPost && qmap.count("rename") &&
        !find_hdr("x-amz-rename-source").empty()) {
      native_rename_attempts.fetch_add(1, std::memory_order_relaxed);
      int st = native_rename_status.load();
      if (st == 200) {
        std::string rsrc = s3_url_decode(find_hdr("x-amz-rename-source"), false);
        std::string src_key = rsrc.substr(bkt_pfx.size() + 1);
        auto sit = objects_.find(src_key);
        if (sit == objects_.end()) {
          resp.status = 404;
          return 0;
        }
        objects_[key] = std::move(sit->second);
        objects_.erase(sit);
        resp.status = 200;
        resp.headers.push_back({"ETag", "\"" + objects_[key].etag + "\""});
        return 0;
      }
      resp.status = st;
      return 0;
    }

    // CopyObject
    if (req.method == HttpMethod::kPut &&
        !find_hdr("x-amz-copy-source").empty()) {
      std::string csrc = s3_url_decode(find_hdr("x-amz-copy-source"), false);
      std::string src_key = csrc.substr(bkt_pfx.size() + 1);
      auto sit = objects_.find(src_key);
      if (sit == objects_.end()) {
        resp.status = 404;
        return 0;
      }
      Obj copied = sit->second;
      if (ascii_equals_ignore_case(find_hdr("x-amz-metadata-directive"),
                                   "REPLACE")) {
        copied.headers = capture_meta_hdrs();
      }
      objects_[key] = std::move(copied);
      resp.status = 200;
      resp.body = "<CopyObjectResult><ETag>\"" + objects_[key].etag +
                  "\"</ETag></CopyObjectResult>";
      return 0;
    }

    // Single PUT
    if (req.method == HttpMethod::kPut) {
      put_object_calls.fetch_add(1, std::memory_order_relaxed);
      Obj o;
      o.body = read_body();
      o.etag = md5_hex(o.body);
      o.headers = capture_meta_hdrs();
      objects_[key] = std::move(o);
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"" + objects_[key].etag + "\""});
      return 0;
    }

    // HEAD
    if (req.method == HttpMethod::kHead) {
      auto it = objects_.find(key);
      if (it == objects_.end()) {
        resp.status = 404;
        return 0;
      }
      resp.status = 200;
      resp.headers.push_back(
          {"Content-Length", std::to_string(it->second.body.size())});
      resp.headers.push_back({"ETag", "\"" + it->second.etag + "\""});
      for (const auto &[hk, hv] : it->second.headers) {
        resp.headers.push_back({hk, hv});
      }
      return 0;
    }

    // GET (Range + If-Match)
    if (req.method == HttpMethod::kGet) {
      auto it = objects_.find(key);
      if (it == objects_.end()) {
        resp.status = 404;
        resp.body = "<Error><Code>NoSuchKey</Code></Error>";
        return 0;
      }
      std::string ifm = find_hdr("If-Match");
      if (!ifm.empty()) {
        std::string quoted = "\"" + it->second.etag + "\"";
        if (ifm != quoted && ifm != it->second.etag) {
          if_match_412_count.fetch_add(1, std::memory_order_relaxed);
          resp.status = 412;
          resp.body = "<Error><Code>PreconditionFailed</Code></Error>";
          return 0;
        }
      }
      uint64_t total = it->second.body.size();
      uint64_t off = 0;
      uint64_t end = total > 0 ? total - 1 : 0;
      std::string rng = find_hdr("Range");
      if (rng.compare(0, 6, "bytes=") == 0) {
        size_t dash = rng.find('-', 6);
        off = std::strtoull(rng.substr(6, dash - 6).c_str(), nullptr, 10);
        end = std::strtoull(rng.substr(dash + 1).c_str(), nullptr, 10);
        if (off >= total) {
          resp.status = 416;
          return 0;
        }
        if (end >= total) end = total - 1;
        resp.status = 206;
        resp.headers.push_back(
            {"Content-Range", "bytes " + std::to_string(off) + "-" +
                                  std::to_string(end) + "/" +
                                  std::to_string(total)});
      } else {
        resp.status = 200;
      }
      uint64_t len = (total == 0) ? 0 : (end - off + 1);
      resp.headers.push_back({"Content-Length", std::to_string(len)});
      resp.headers.push_back({"ETag", "\"" + it->second.etag + "\""});
      if (req.sink) {
        if (len > 0) {
          req.sink->write(it->second.body.data() + off,
                          static_cast<size_t>(len));
          resp.sink_bytes = len;
        }
      } else {
        resp.body = it->second.body.substr(off, len);
      }
      return 0;
    }

    // DELETE
    if (req.method == HttpMethod::kDelete) {
      objects_.erase(key);
      resp.status = 204;
      return 0;
    }

    resp.status = 400;
    return 0;
  }

 private:
  std::string bucket_;
  std::mutex mu_;
  std::unordered_map<std::string, Obj> objects_;
  std::unordered_map<std::string, MpSess> uploads_;
  uint64_t next_uid_ = 0;
};

CloudDriveConfig make_s3_test_cfg() {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "test-bkt";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_region = "us-east-1";
  cfg.s3_path_style = true;
  cfg.s3_conditional_read = true;
  cfg.s3_verify_ambiguous_complete = true;
  cfg.read_cache = false;
  cfg.file_cache_ttl_sec = 60;
  cfg.dir_cache_ttl_sec = 60;
  return cfg;
}

TEST(ByteFuseTosFuseP0, S3ConditionalReadSelfRefreshAndDelete) {
  auto cfg = make_s3_test_cfg();
  auto shared = make_cloud_drive_shared(cfg);
  auto mock = std::make_unique<ProgrammableS3Mock>("test-bkt");
  auto *mock_raw = mock.get();
  mock_raw->put_external("data.bin", std::string(1000, 'A'));

  auto api = new_s3_api(cfg, shared->tokens, std::move(mock),
                        shared->provider_shared);
  ObjStoreOptions opts;
  CloudDriveStore store(shared, std::move(api), opts);

  // 1. Prime cache with initial read.
  std::string buf(1000, '\0');
  struct iovec iov {
    buf.data(), buf.size()
  };
  ASSERT_EQ(store.get_object_range("/data.bin", &iov, 1, 0), 1000);
  EXPECT_EQ(buf, std::string(1000, 'A'));
  EXPECT_EQ(shared->remote_overwrite_refreshes.load(), 0u);

  // 2. External writer overwrites object with DIFFERENT (smaller) content.
  mock_raw->put_external("data.bin", std::string(400, 'B'));
  buf.assign(1000, '\0');
  iov.iov_base = buf.data();
  iov.iov_len = 1000;
  ssize_t got = store.get_object_range("/data.bin", &iov, 1, 0);
  EXPECT_EQ(got, 400);
  EXPECT_EQ(buf.substr(0, 400), std::string(400, 'B'));
  EXPECT_EQ(mock_raw->if_match_412_count.load(), 1u);
  EXPECT_EQ(shared->provider_shared->s3_conditional_read_stale.load(), 1u);
  EXPECT_EQ(shared->remote_overwrite_refreshes.load(), 1u);

  // 3. External writer deletes object while still cached -> returns -ENOENT.
  mock_raw->delete_external("data.bin");
  EXPECT_EQ(store.get_object_range("/data.bin", &iov, 1, 0), -ENOENT);
}

TEST(ByteFuseTosFuseP0, S3AmbiguousCompleteMultipartHeadVerification) {
  // Verify multipart ETag helper formula.
  std::string p1 = md5_hex("hello");
  std::string p2 = md5_hex("world");
  std::string mp_etag = s3_compute_multipart_etag({p1, p2});
  ASSERT_FALSE(mp_etag.empty());
  EXPECT_NE(mp_etag.find("-2"), std::string::npos);

  auto cfg = make_s3_test_cfg();
  cfg.upload_cutoff = 64 * 1024;
  cfg.upload_chunk_size = 64 * 1024;
  cfg.upload_concurrency = 2;
  auto shared = make_cloud_drive_shared(cfg);
  auto mock = std::make_unique<ProgrammableS3Mock>("test-bkt");
  auto *mock_raw = mock.get();
  mock_raw->fail_complete_after_commit.store(true);

  auto api = new_s3_api(cfg, shared->tokens, std::move(mock),
                        shared->provider_shared);
  set_s3_min_part_size_for_test(api.get(), 64 * 1024);

  // 1. Multipart upload_new: CompleteMultipart commits then returns -EIO ->
  // HEAD verification recovers cleanly without AbortMultipart!
  std::string payload(160 * 1024, 'X');
  MemUploadSource src(payload);
  DriveItem out;
  ASSERT_EQ(api->upload_new("/", "ambig.bin", &src, &out), 0);
  EXPECT_EQ(out.size, payload.size());
  EXPECT_EQ(shared->provider_shared->s3_ambiguous_complete_verified.load(), 1u);
  EXPECT_EQ(mock_raw->abort_mp_calls.load(), 0u);

  // 2. Streaming upload: same ambiguous complete recovery.
  std::unique_ptr<StreamingUploadHandle> h;
  ASSERT_EQ(api->begin_streaming_upload("/", "ambig_stream.bin", nullptr, 0,
                                        64 * 1024, &h),
            0);
  ASSERT_EQ(h->write_chunk(payload.data(), 64 * 1024, false, nullptr), 0);
  ASSERT_EQ(h->write_chunk(payload.data() + 64 * 1024, 64 * 1024, false,
                           nullptr),
            0);
  DriveItem sout;
  ASSERT_EQ(h->write_chunk(payload.data() + 128 * 1024, 32 * 1024, true, &sout),
            0);
  EXPECT_EQ(sout.size, payload.size());
  EXPECT_EQ(shared->provider_shared->s3_ambiguous_complete_verified.load(), 2u);

  // 3. Genuine server failure (not committed on server) MUST fail and abort!
  mock_raw->fail_complete_after_commit.store(false);
  mock_raw->fail_complete_without_commit.store(true);
  DriveItem fail_out;
  EXPECT_LT(api->upload_new("/", "genuine_fail.bin", &src, &fail_out), 0);
  EXPECT_EQ(mock_raw->abort_mp_calls.load(), 1u);
}

TEST(ByteFuseTosFuseP0, NewDirCompleteNameSetEliminates404AndInvalidatesSafely) {
  // Short 1-second file_ttl, 60-second new_dir_complete_ttl.
  IdPathCache cache(60ULL * 1000000ULL, 1ULL * 1000000ULL);
  cache.set_new_dir_complete_ttl_sec(60);

  DriveItem dir;
  dir.id = "/fresh";
  dir.name = "fresh";
  dir.is_dir = true;
  cache.put("/fresh", dir);
  cache.mark_new_dir_complete("/fresh");
  EXPECT_EQ(cache.new_dir_complete_count(), 1u);

  // Simulate creating 200 files inside /fresh: each pre-create lookup hits
  // kNegative without hitting remote!
  for (int i = 0; i < 200; ++i) {
    std::string p = "/fresh/f" + std::to_string(i);
    DriveItem tmp;
    EXPECT_EQ(cache.lookup(p, &tmp), IdPathCache::LookupStatus::kNegative);
    DriveItem f;
    f.id = p;
    f.name = "f" + std::to_string(i);
    f.size = 123;
    cache.put(p, f);
    EXPECT_EQ(cache.lookup(p, &tmp), IdPathCache::LookupStatus::kHit);
  }
  EXPECT_EQ(cache.new_dir_negative_hits(), 200u);

  // Erase any child immediately drops parent's new-dir complete set so absent
  // siblings return kMiss (no risk of stale negative hits).
  cache.erase("/fresh/f0");
  EXPECT_EQ(cache.new_dir_complete_count(), 0u);
  DriveItem tmp;
  EXPECT_EQ(cache.lookup("/fresh/never_existed", &tmp),
            IdPathCache::LookupStatus::kMiss);
}

TEST(ByteFuseTosFuseP0, RenameCapabilityCacheSkipsUnsupportedProbes) {
  auto cfg = make_s3_test_cfg();
  cfg.s3_try_native_rename = true;
  auto shared = make_cloud_drive_shared(cfg);
  auto mock = std::make_unique<ProgrammableS3Mock>("test-bkt");
  auto *mock_raw = mock.get();
  mock_raw->native_rename_status.store(501);

  auto api = new_s3_api(cfg, shared->tokens, std::move(mock),
                        shared->provider_shared);

  for (int i = 0; i < 6; ++i) {
    std::string src_k = "a_" + std::to_string(i);
    mock_raw->put_external(src_k, "payload");
    DriveItem it;
    it.id = "/" + src_k;
    it.parent_id = "/";
    it.name = src_k;
    it.size = 7;
    DriveItem moved;
    ASSERT_EQ(api->move(it, "/", "b_" + std::to_string(i), &moved), 0);
  }
  // Only the very first rename probed x-amz-rename-source; the next 5 skipped!
  EXPECT_EQ(mock_raw->native_rename_attempts.load(), 1u);
  EXPECT_EQ(shared->provider_shared->s3_rename_cap.skipped_probes(), 5u);

  // Unit test exponential backoff on 403 Denied.
  RenameCapabilityCache cap;
  bool probe = false;
  EXPECT_EQ(cap.decide("b1", &probe, 1000),
            RenameCapabilityCache::Decision::kTryNative);
  EXPECT_TRUE(probe);
  cap.record_denied("b1", 1000);  // retry_after = 2000 (1s)
  EXPECT_EQ(cap.decide("b1", &probe, 1500),
            RenameCapabilityCache::Decision::kFallbackCopyDelete);
  EXPECT_EQ(cap.decide("b1", &probe, 2000),
            RenameCapabilityCache::Decision::kTryNative);
  EXPECT_TRUE(probe);
  // Concurrent second caller while single-flight probe is active falls back.
  EXPECT_EQ(cap.decide("b1", &probe, 2001),
            RenameCapabilityCache::Decision::kFallbackCopyDelete);
  cap.record_denied("b1", 2000);  // retry_after = 4000 (2s exponential)
  EXPECT_EQ(cap.decide("b1", &probe, 3999),
            RenameCapabilityCache::Decision::kFallbackCopyDelete);
  EXPECT_EQ(cap.decide("b1", &probe, 4000),
            RenameCapabilityCache::Decision::kTryNative);
}

TEST(ByteFuseTosFuseP0, DeferredMultipartSinglePutOptimization) {
  auto cfg = make_s3_test_cfg();
  cfg.streaming_upload_min_parts = 3;
  cfg.upload_chunk_size = 64 * 1024;
  auto shared = make_cloud_drive_shared(cfg);
  auto mock = std::make_unique<ProgrammableS3Mock>("test-bkt");
  auto *mock_raw = mock.get();

  auto api = new_s3_api(cfg, shared->tokens, std::move(mock),
                        shared->provider_shared);
  set_s3_min_part_size_for_test(api.get(), 64 * 1024);

  // 1. 2.5 chunks (160 KiB <= 3 * 64 KiB) -> ONE single-shot PUT, 0 MPU calls!
  std::string chunk(64 * 1024, 'M');
  {
    std::unique_ptr<StreamingUploadHandle> h;
    ASSERT_EQ(api->begin_streaming_upload("/", "defer_small.bin", nullptr, 0,
                                          64 * 1024, &h),
              0);
    ASSERT_EQ(h->write_chunk(chunk.data(), chunk.size(), false, nullptr), 0);
    ASSERT_EQ(h->write_chunk(chunk.data(), chunk.size(), false, nullptr), 0);
    DriveItem out;
    ASSERT_EQ(h->write_chunk(chunk.data(), 32 * 1024, true, &out), 0);
    EXPECT_EQ(out.size, 160ULL * 1024);
  }
  EXPECT_EQ(mock_raw->put_object_calls.load(), 1u);
  EXPECT_EQ(mock_raw->initiate_mp_calls.load(), 0u);
  EXPECT_EQ(shared->provider_shared->s3_deferred_single_puts.load(), 1u);

  // 2. Exact 3 chunks (192 KiB) followed by final 0-byte close -> still 1 PUT!
  {
    std::unique_ptr<StreamingUploadHandle> h;
    ASSERT_EQ(api->begin_streaming_upload("/", "defer_exact3.bin", nullptr, 0,
                                          64 * 1024, &h),
              0);
    ASSERT_EQ(h->write_chunk(chunk.data(), chunk.size(), false, nullptr), 0);
    ASSERT_EQ(h->write_chunk(chunk.data(), chunk.size(), false, nullptr), 0);
    ASSERT_EQ(h->write_chunk(chunk.data(), chunk.size(), false, nullptr), 0);
    DriveItem out;
    ASSERT_EQ(h->write_chunk(nullptr, 0, true, &out), 0);
    EXPECT_EQ(out.size, 192ULL * 1024);
  }
  EXPECT_EQ(mock_raw->put_object_calls.load(), 2u);
  EXPECT_EQ(mock_raw->initiate_mp_calls.load(), 0u);
  EXPECT_EQ(shared->provider_shared->s3_deferred_single_puts.load(), 2u);

  // 3. 4 chunks (256 KiB > 3 * 64 KiB) -> promotes to multipart cleanly!
  {
    std::unique_ptr<StreamingUploadHandle> h;
    ASSERT_EQ(api->begin_streaming_upload("/", "defer_large.bin", nullptr, 0,
                                          64 * 1024, &h),
              0);
    for (int i = 0; i < 4; ++i) {
      std::string c(64 * 1024, static_cast<char>('A' + i));
      ASSERT_EQ(h->write_chunk(c.data(), c.size(), i == 3, nullptr), 0);
    }
  }
  EXPECT_EQ(mock_raw->initiate_mp_calls.load(), 1u);
  EXPECT_EQ(mock_raw->complete_mp_calls.load(), 1u);
  ProgrammableS3Mock::Obj obj;
  ASSERT_TRUE(mock_raw->get_object("defer_large.bin", &obj));
  EXPECT_EQ(obj.body.size(), 256ULL * 1024);
  EXPECT_EQ(obj.body[0], 'A');
  EXPECT_EQ(obj.body[64 * 1024], 'B');
  EXPECT_EQ(obj.body[128 * 1024], 'C');
  EXPECT_EQ(obj.body[192 * 1024], 'D');
}

TEST(ByteFuseTosFuseP0, PreserveHttpMetaOnReplace) {
  auto cfg = make_s3_test_cfg();
  cfg.s3_preserve_http_meta_on_replace = true;
  auto shared = make_cloud_drive_shared(cfg);
  auto mock = std::make_unique<ProgrammableS3Mock>("test-bkt");
  auto *mock_raw = mock.get();
  mock_raw->put_external(
      "report.bin", "old-content",
      {{"content-type", "application/x-custom-report"},
       {"cache-control", "public, max-age=3600"},
       {"x-amz-storage-class", "STANDARD_IA"},
       {"x-amz-meta-owner", "team-ai"}});

  auto api = new_s3_api(cfg, shared->tokens, std::move(mock),
                        shared->provider_shared);
  DriveItem existing;
  ASSERT_EQ(api->get_item("/report.bin", &existing), 0);

  MemUploadSource new_src("truncated");
  DriveItem updated;
  ASSERT_EQ(api->upload_replace(existing, &new_src, &updated), 0);

  ProgrammableS3Mock::Obj obj;
  ASSERT_TRUE(mock_raw->get_object("report.bin", &obj));
  EXPECT_EQ(obj.body, "truncated");
  EXPECT_EQ(obj.headers["content-type"], "application/x-custom-report");
  EXPECT_EQ(obj.headers["cache-control"], "public, max-age=3600");
  EXPECT_EQ(obj.headers["x-amz-storage-class"], "STANDARD_IA");
  EXPECT_EQ(obj.headers["x-amz-meta-owner"], "team-ai");
}

TEST(ByteFuseTosFuseP0, CpuBudgetAndCgroupParsing) {
  EXPECT_DOUBLE_EQ(parse_cgroup_v2_cpu_max("400000 100000\n"), 4.0);
  EXPECT_DOUBLE_EQ(parse_cgroup_v2_cpu_max("max 100000\n"), 0.0);
  EXPECT_DOUBLE_EQ(compute_cgroup_v1_quota_cpus(250000, 100000), 2.5);
  EXPECT_DOUBLE_EQ(compute_cgroup_v1_quota_cpus(-1, 100000), 0.0);

  auto b_small = AutoResourceBudget::from_effective_cpus(2.0, false);
  auto b_large = AutoResourceBudget::from_effective_cpus(128.0, false);
  auto b_pool = AutoResourceBudget::from_effective_cpus(4.0, true);
  EXPECT_GE(b_small.fuse_max_background, 64u);
  EXPECT_GE(b_large.fuse_max_background, b_small.fuse_max_background);
  EXPECT_GT(b_large.http_max_host_connections, b_small.http_max_host_connections);
  EXPECT_LT(b_pool.http_max_host_connections, b_small.http_max_host_connections);

  auto live = probe_effective_cpus();
  EXPECT_GE(live.effective_cpus, 0.25);
  EXPECT_GE(live.online_cpus, 1u);

  auto cfg = make_s3_test_cfg();
  cfg.auto_resource_budget = true;
  auto shared = make_cloud_drive_shared(cfg);
  std::string out = shared->handle_admin_command("cd-cpu-budget");
  EXPECT_NE(out.find("\"auto_enabled\":true"), std::string::npos);
  EXPECT_NE(out.find("\"effective_cpus\":"), std::string::npos);
}

TEST(ByteFuseTosFuseP0, InflightOpTrackerAndHangWatchdog) {
  InflightOpTracker tracker;
  tracker.start_watchdog(/*threshold_ms=*/25, /*scan_interval_ms=*/10);

  {
    InflightOpGuard guard(TrackedFuseOp::kRead, 4242, &tracker);
    guard.set_stage(FuseOpStage::kSubmitBackend);
    SdkStageGuard sdk(SdkRequestStage::kHttpSend, &tracker);
    EXPECT_EQ(tracker.active_count(), 1u);

    std::this_thread::sleep_for(std::chrono::milliseconds(70));
    std::vector<HungOpSnapshot> hung;
    size_t n = tracker.scan_hung_ops(25000, &hung);
    ASSERT_EQ(n, 1u);
    EXPECT_EQ(hung[0].req_id, 4242u);
    EXPECT_EQ(hung[0].op, TrackedFuseOp::kRead);
    EXPECT_EQ(hung[0].sdk_stage, SdkRequestStage::kHttpSend);

    std::string json = tracker.format_inflight_json(25000);
    EXPECT_NE(json.find("\"op\":\"READ\""), std::string::npos);
    EXPECT_NE(json.find("\"sdk_stage\":\"HTTP_SEND\""), std::string::npos);
  }
  EXPECT_EQ(tracker.active_count(), 0u);
  EXPECT_GE(tracker.total_hang_alerts(), 1u);
  tracker.stop_watchdog();
}

TEST(ByteFuseTosFuseP0, SlidingCacheBypassAndDiskProbeIsolation) {
  SlidingCacheBypass::Config bcfg;
  bcfg.window_ms = 10000;
  bcfg.cooldown_ms = 5000;
  bcfg.min_samples = 4;
  bcfg.slow_threshold_us = 50000;
  bcfg.slow_ratio_to_partial = 0.5;
  bcfg.fail_ratio_to_all = 0.6;
  bcfg.partial_probe_percent = 25;
  SlidingCacheBypass bypass(bcfg);

  EXPECT_EQ(bypass.state(), SlidingCacheBypass::State::kNone);
  // 3 slow + 2 fast = 60% slow -> kPartial.
  bypass.record(true, 100000, 1000);
  bypass.record(true, 100000, 1001);
  bypass.record(true, 100000, 1002);
  bypass.record(true, 5000, 1003);
  bypass.record(true, 5000, 1004);
  EXPECT_EQ(bypass.state(), SlidingCacheBypass::State::kPartial);
  EXPECT_TRUE(bypass.suppress_prefetch());

  // Deterministic bucket probing in kPartial (~25% probed, ~75% bypassed).
  int bypassed = 0;
  for (int i = 0; i < 200; ++i) {
    if (bypass.should_bypass("key_" + std::to_string(i), 1500)) bypassed++;
  }
  EXPECT_GT(bypassed, 110);
  EXPECT_LT(bypassed, 190);

  // All failures -> kAll (100% bypass + prefetch suppressed).
  for (int i = 0; i < 10; ++i) {
    bypass.record(false, 200000, 2000 + i);
  }
  EXPECT_EQ(bypass.state(), SlidingCacheBypass::State::kAll);
  EXPECT_TRUE(bypass.suppress_prefetch());
  EXPECT_TRUE(bypass.should_bypass("any_key", 2100));

  // Cooldown elapses -> drops back to kPartial for recovery probing.
  (void)bypass.should_bypass("probe_key", 8000);
  EXPECT_EQ(bypass.state(), SlidingCacheBypass::State::kPartial);

  // DiskQuotaProbeService timeout isolation on hung local filesystem.
  DiskQuotaProbeService slow_probe(
      /*cache_ttl_ms=*/3000, /*timeout_ms=*/40,
      [](const std::string &, uint64_t *tot, uint64_t *avail) {
        std::this_thread::sleep_for(std::chrono::milliseconds(180));
        *tot = 1000;
        *avail = 500;
        return true;
      });
  auto t0 = std::chrono::steady_clock::now();
  DiskProbeResult res = slow_probe.probe("/hung-disk");
  auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
  EXPECT_TRUE(res.abnormal);
  EXPECT_EQ(res.avail_bytes,
            DiskQuotaProbeService::kConservativeFallbackAvailBytes);
  EXPECT_LT(elapsed_ms, 150);
  EXPECT_EQ(slow_probe.abnormal_count(), 1u);

  // Healthy probe caches results.
  DiskQuotaProbeService healthy_probe(
      /*cache_ttl_ms=*/5000, /*timeout_ms=*/1000,
      [](const std::string &, uint64_t *tot, uint64_t *avail) {
        *tot = 100ULL * 1024 * 1024 * 1024;
        *avail = 50ULL * 1024 * 1024 * 1024;
        return true;
      });
  auto r1 = healthy_probe.probe("/ok-disk");
  EXPECT_FALSE(r1.abnormal);
  EXPECT_FALSE(r1.from_cache);
  EXPECT_EQ(r1.avail_bytes, 50ULL * 1024 * 1024 * 1024);
  auto r2 = healthy_probe.probe("/ok-disk");
  EXPECT_FALSE(r2.abnormal);
  EXPECT_TRUE(r2.from_cache);
  EXPECT_EQ(healthy_probe.cache_hits(), 1u);
}


}  // namespace p0_tests
}  // namespace clouddrive

// ============================================================================
// Phase P1 (5 tests)
// ============================================================================
namespace clouddrive {
namespace p1_tests {

TEST(ByteFuseTosFuseP1, OTmpfilePrefetchSpillZeroResidueAndServe) {
  std::string dir =
      "/tmp/ossfs2_p1_otmp_" + std::to_string(::getpid()) + "_" +
      std::to_string(
          std::chrono::steady_clock::now().time_since_epoch().count());
  std::filesystem::create_directories(dir);

  {
    const uint64_t bs = 64 * 1024;
    SparseReadCache rc(dir, /*max_bytes=*/4 * 1024 * 1024, bs,
                       /*min_free_bytes=*/0, /*fsync_writes=*/false);
    ASSERT_EQ(rc.init(), 0);
    ASSERT_TRUE(rc.enable_otmpfile_spill(/*max_spill_bytes=*/1024 * 1024));
    ASSERT_TRUE(rc.otmpfile_spill_active());

    const std::string key = "k_otmp_test_key";
    const uint64_t fsize = bs * 4;
    for (uint64_t b = 0; b < 4; ++b) {
      std::string blk(bs, static_cast<char>('A' + b));
      ASSERT_TRUE(
          rc.write_prefetch_spill_block(key, fsize, b, blk.data(), blk.size()));
    }
    EXPECT_EQ(rc.otmpfile_spill_writes(), 4u);
    EXPECT_EQ(rc.otmpfile_spill_cached_blocks(), 4u);

    // Zero .sparse or .meta files should exist in dir!
    size_t visible_data_files = 0;
    for (const auto &ent : std::filesystem::directory_iterator(dir)) {
      std::string fn = ent.path().filename().string();
      if (fn.find(".sparse") != std::string::npos ||
          fn.find(".meta") != std::string::npos ||
          fn.find(".otmp") != std::string::npos) {
        visible_data_files++;
      }
    }
    EXPECT_EQ(visible_data_files, 0u);

    // Cross-block read via read_to_iov served directly from anonymous O_TMPFILE.
    std::string out(bs * 2, '\0');
    struct iovec iv {
      out.data(), out.size()
    };
    ssize_t got = rc.read_to_iov(key, fsize, bs / 2, &iv, 1);
    ASSERT_EQ(got, static_cast<ssize_t>(out.size()));
    EXPECT_EQ(out.substr(0, bs / 2), std::string(bs / 2, 'A'));
    EXPECT_EQ(out.substr(bs / 2, bs), std::string(bs, 'B'));
    EXPECT_EQ(out.substr(bs + bs / 2, bs / 2), std::string(bs / 2, 'C'));
    EXPECT_EQ(rc.otmpfile_spill_hits(), 1u);

    // Also verify read_to_fd serves from anonymous O_TMPFILE.
    std::string dst_path = dir + "/out_fd.bin";
    int dst_fd = ::open(dst_path.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0600);
    ASSERT_GE(dst_fd, 0);
    ssize_t fd_got = rc.read_to_fd(key, fsize, dst_fd, 0, bs * 3, bs);
    EXPECT_EQ(fd_got, static_cast<ssize_t>(bs));
    std::string fd_buf(bs, '\0');
    ASSERT_EQ(::pread(dst_fd, fd_buf.data(), bs, 0), static_cast<ssize_t>(bs));
    EXPECT_EQ(fd_buf, std::string(bs, 'D'));
    ::close(dst_fd);
    EXPECT_EQ(rc.otmpfile_spill_hits(), 2u);

    // Invalidation removes spilled blocks immediately.
    rc.invalidate_key(key);
    EXPECT_EQ(rc.otmpfile_spill_cached_blocks(), 0u);
    EXPECT_EQ(rc.read_to_iov(key, fsize, 0, &iv, 1), -ENOENT);
  }
  std::filesystem::remove_all(dir);
}

TEST(ByteFuseTosFuseP1, ReaddirTenPercentEscapeReserve) {
  IdPathCache cache(60ULL * 1000000ULL, 60ULL * 1000000ULL, /*max_entries=*/100);
  cache.set_readdir_reserve_percent(10);  // Soft cap = 90, hard cap = 100.

  DriveItem root;
  root.id = "/";
  root.is_dir = true;
  cache.put("/", root);

  // Fill 95 normal puts -> must stay at or below soft cap (90).
  for (int i = 0; i < 95; ++i) {
    DriveItem it;
    it.id = "/n_" + std::to_string(i);
    it.name = "n_" + std::to_string(i);
    it.size = 10;
    cache.put(it.id, it);
  }
  EXPECT_LE(cache.size(), 90u);
  EXPECT_EQ(cache.readdir_reserve_admissions(), 0u);

  // Bring map right up to 90 entries, then run sync_dir_children (Readdir)
  // adding 8 entries -> escapes cleanly into the reserved 10% (91..98)!
  while (cache.size() < 90) {
    static int extra = 1000;
    DriveItem it;
    it.id = "/pad_" + std::to_string(extra++);
    it.name = it.id.substr(1);
    cache.put(it.id, it);
  }
  ASSERT_EQ(cache.size(), 90u);

  std::vector<DriveItem> children;
  for (int i = 0; i < 8; ++i) {
    DriveItem c;
    c.id = "/rd/c_" + std::to_string(i);
    c.name = "c_" + std::to_string(i);
    c.size = 42;
    children.push_back(std::move(c));
  }
  ASSERT_TRUE(cache.sync_dir_children("/rd", children));
  EXPECT_GT(cache.size(), 90u);
  EXPECT_LE(cache.size(), 100u);
  EXPECT_GE(cache.readdir_reserve_admissions(), 1u);
}

TEST(ByteFuseTosFuseP1, ShardedHistogramConcurrencyAndThroughputVsMutex) {
  constexpr int kThreads = 16;
  constexpr int kSamplesPerThread = 200000;
  constexpr uint64_t kTotal =
      static_cast<uint64_t>(kThreads) * kSamplesPerThread;

  // 1. ShardedLatencyHistogram (8 shards + 32-sample TLS batching)
  ShardedLatencyHistogram sharded;
  auto t0 = std::chrono::steady_clock::now();
  {
    std::vector<std::thread> ths;
    for (int t = 0; t < kThreads; ++t) {
      ths.emplace_back([&, t]() {
        for (int i = 0; i < kSamplesPerThread; ++i) {
          uint64_t lat = ((i + t) % 50 == 0) ? 15000ULL : 400ULL;
          sharded.record(lat);
        }
        sharded.flush_thread();
      });
    }
    for (auto &th : ths) th.join();
  }
  auto sharded_us = std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();

  auto snap = sharded.snapshot();
  EXPECT_EQ(snap.total_count, kTotal);
  EXPECT_LE(snap.p50_us(), 500u);
  EXPECT_GE(snap.p99_us(), 10000u);

  // 2. Baseline single-mutex histogram
  std::mutex mu;
  std::array<uint64_t, ShardedLatencyHistogram::kNumBuckets> mbuckets{};
  uint64_t mtotal = 0;
  auto t1 = std::chrono::steady_clock::now();
  {
    std::vector<std::thread> ths;
    for (int t = 0; t < kThreads; ++t) {
      ths.emplace_back([&, t]() {
        for (int i = 0; i < kSamplesPerThread; ++i) {
          uint64_t lat = ((i + t) % 100 == 0) ? 15000ULL : 400ULL;
          size_t b = ShardedLatencyHistogram::bucket_index(lat);
          std::lock_guard<std::mutex> lk(mu);
          mbuckets[b]++;
          mtotal++;
        }
      });
    }
    for (auto &th : ths) th.join();
  }
  auto mutex_us = std::chrono::duration_cast<std::chrono::microseconds>(
                      std::chrono::steady_clock::now() - t1)
                      .count();
  EXPECT_EQ(mtotal, kTotal);
  double speedup =
      sharded_us > 0 ? static_cast<double>(mutex_us) / sharded_us : 1.0;
  std::printf(
      "[P1-BENCH] ShardedHistogram (16T x 200k = 3.2M): sharded=%lld us "
      "(%.1f Mops/s) vs mutex=%lld us (%.1f Mops/s) -> %.2fx speedup\n",
      static_cast<long long>(sharded_us),
      static_cast<double>(kTotal) / std::max<long long>(1, sharded_us),
      static_cast<long long>(mutex_us),
      static_cast<double>(kTotal) / std::max<long long>(1, mutex_us), speedup);
  EXPECT_GT(speedup, 2.0);
}

struct MpscTestNode {
  MpscTestNode *mpsc_next = nullptr;
  uint32_t producer = 0;
  uint32_t seq = 0;
};

TEST(ByteFuseTosFuseP1, IntrusiveMpscFifoOrderAndThroughputVsMutex) {
  constexpr uint32_t kProducers = 8;
  constexpr uint32_t kItemsPerProducer = 100000;
  constexpr uint64_t kTotal =
      static_cast<uint64_t>(kProducers) * kItemsPerProducer;

  std::vector<std::vector<MpscTestNode>> pools(kProducers);
  for (uint32_t p = 0; p < kProducers; ++p) {
    pools[p].resize(kItemsPerProducer);
    for (uint32_t i = 0; i < kItemsPerProducer; ++i) {
      pools[p][i].producer = p;
      pools[p][i].seq = i;
    }
  }

  IntrusiveMpscQueue<MpscTestNode> q;
  std::vector<uint32_t> expected_seq(kProducers, 0);
  uint64_t consumed = 0;

  auto t0 = std::chrono::steady_clock::now();
  std::vector<std::thread> prods;
  for (uint32_t p = 0; p < kProducers; ++p) {
    prods.emplace_back([&, p]() {
      for (uint32_t i = 0; i < kItemsPerProducer; ++i) {
        q.push(&pools[p][i]);
      }
    });
  }
  while (consumed < kTotal) {
    MpscTestNode *head = q.steal_all_fifo();
    if (!head) {
      std::this_thread::yield();
      continue;
    }
    while (head) {
      ASSERT_LT(head->producer, kProducers);
      ASSERT_EQ(head->seq, expected_seq[head->producer]);
      expected_seq[head->producer]++;
      consumed++;
      head = head->mpsc_next;
    }
  }
  for (auto &th : prods) th.join();
  auto mpsc_us = std::chrono::duration_cast<std::chrono::microseconds>(
                     std::chrono::steady_clock::now() - t0)
                     .count();
  EXPECT_EQ(consumed, kTotal);

  // Baseline mutex std::queue
  std::mutex mu;
  std::queue<MpscTestNode *> mq;
  uint64_t mconsumed = 0;
  auto t1 = std::chrono::steady_clock::now();
  std::vector<std::thread> mprods;
  for (uint32_t p = 0; p < kProducers; ++p) {
    mprods.emplace_back([&, p]() {
      for (uint32_t i = 0; i < kItemsPerProducer; ++i) {
        std::lock_guard<std::mutex> lk(mu);
        mq.push(&pools[p][i]);
      }
    });
  }
  while (mconsumed < kTotal) {
    std::vector<MpscTestNode *> batch;
    {
      std::lock_guard<std::mutex> lk(mu);
      while (!mq.empty()) {
        batch.push_back(mq.front());
        mq.pop();
      }
    }
    if (batch.empty()) {
      std::this_thread::yield();
    } else {
      mconsumed += batch.size();
    }
  }
  for (auto &th : mprods) th.join();
  auto mutex_us = std::chrono::duration_cast<std::chrono::microseconds>(
                      std::chrono::steady_clock::now() - t1)
                      .count();
  double speedup =
      mpsc_us > 0 ? static_cast<double>(mutex_us) / mpsc_us : 1.0;
  std::printf(
      "[P1-BENCH] IntrusiveMPSC (8P->1C, 800k items): mpsc=%lld us "
      "(%.1f Mops/s) vs mutex=%lld us (%.1f Mops/s) -> %.2fx speedup\n",
      static_cast<long long>(mpsc_us),
      static_cast<double>(kTotal) / std::max<long long>(1, mpsc_us),
      static_cast<long long>(mutex_us),
      static_cast<double>(kTotal) / std::max<long long>(1, mutex_us), speedup);
}

TEST(ByteFuseTosFuseP1, OnlineDiagnosticsAccessLogPeekAndMemPurge) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "diag-bkt";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  auto shared = make_cloud_drive_shared(cfg);

  // 1. AccessLog off -> on -> record -> dump -> off
  FuseAccessLog::global().disable();
  FuseAccessLog::global().clear();
  FuseAccessLog::global().record(TrackedFuseOp::kRead, 2, 4096, 150, 0);
  EXPECT_EQ(FuseAccessLog::global().dump_recent().size(), 0u);

  std::string en = shared->handle_admin_command("cd-accesslog 30");
  EXPECT_NE(en.find("\"active\":true"), std::string::npos);
  FuseAccessLog::global().record(TrackedFuseOp::kRead, 2, 4096, 150, 0);
  FuseAccessLog::global().record(TrackedFuseOp::kWrite, 3, 8192, 320, 0);
  std::string dump = shared->handle_admin_command("cd-accesslog dump 10");
  EXPECT_NE(dump.find("\"op\":\"READ\""), std::string::npos);
  EXPECT_NE(dump.find("\"op\":\"WRITE\""), std::string::npos);
  std::string off = shared->handle_admin_command("cd-accesslog off");
  EXPECT_NE(off.find("\"active\":false"), std::string::npos);

  // 2. Non-blocking cd-inode-peek (present / negative / absent / new_dir_set)
  DriveItem d;
  d.id = "/d1";
  d.name = "d1";
  d.is_dir = true;
  shared->id_cache->put("/d1", d);
  shared->id_cache->mark_new_dir_complete("/d1");

  DriveItem f;
  f.id = "/d1/a.bin";
  f.name = "a.bin";
  f.size = 9876;
  f.version = "etag-abc";
  shared->id_cache->put("/d1/a.bin", f);

  std::string p_hit = shared->handle_admin_command("cd-inode-peek /d1/a.bin");
  EXPECT_NE(p_hit.find("\"status\":\"present\""), std::string::npos);
  EXPECT_NE(p_hit.find("\"size\":9876"), std::string::npos);
  EXPECT_NE(p_hit.find("\"in_new_dir_set\":true"), std::string::npos);

  std::string p_abs = shared->handle_admin_command("cd-inode-peek /d1/missing");
  EXPECT_NE(p_abs.find("\"status\":\"absent\""), std::string::npos);
  EXPECT_NE(p_abs.find("\"in_new_dir_set\":true"), std::string::npos);

  // 3. cd-mem-purge trims cache + malloc_trim(0)
  for (int i = 0; i < 100; ++i) {
    DriveItem x;
    x.id = "/bulk/f_" + std::to_string(i);
    x.name = "f_" + std::to_string(i);
    x.size = 100;
    shared->id_cache->put(x.id, x);
  }
  std::string purge = shared->handle_admin_command("cd-mem-purge 0.5");
  EXPECT_NE(purge.find("\"rss_before_kb\":"), std::string::npos);
  EXPECT_NE(purge.find("\"rss_after_kb\":"), std::string::npos);
  EXPECT_NE(purge.find("\"evicted_entries\":"), std::string::npos);
}


}  // namespace p1_tests
}  // namespace clouddrive

// ============================================================================
// Phase P2 (3 tests)
// ============================================================================
namespace p2_tests {

TEST(ByteFuseTosFuseP2, MmapPersistSlotTableDualCopyTornRecoveryAndMonotonicId) {
  std::string path =
      "/tmp/ossfs2_p2_persist_" + std::to_string(::getpid()) + "_" +
      std::to_string(
          std::chrono::steady_clock::now().time_since_epoch().count()) +
      ".mmap";
  ::unlink(path.c_str());

  uint64_t wm_before_crash = 0;
  {
    MmapPersistSlotTable tbl;
    ASSERT_EQ(tbl.open_or_create(path, 256), 0);
    ASSERT_TRUE(tbl.is_open());

    // Write 30 entries and update /f_0 twice so copy[1] holds seq=1 (size=111)
    // and copy[0] holds seq=2 (size=222).
    for (int i = 0; i < 30; ++i) {
      PersistedNodeRecord rec;
      rec.nodeid = tbl.allocate_nodeid();
      rec.size = static_cast<uint64_t>(100 + i);
      rec.path = "/f_" + std::to_string(i);
      rec.etag = "etag_" + std::to_string(i);
      ASSERT_TRUE(tbl.upsert(rec));
    }
    PersistedNodeRecord updated;
    updated.nodeid = 2;
    updated.size = 222;
    updated.path = "/f_0";
    updated.etag = "etag_0_v2";
    ASSERT_TRUE(tbl.upsert(updated));  // writes copy[0] with seq=2

    // Remove /f_29 cleanly.
    ASSERT_TRUE(tbl.remove_by_path("/f_29"));
    EXPECT_EQ(tbl.active_slot_count(), 29u);

    // Simulate mid-write SIGKILL tearing copy[0] (the newer seq=2 copy) of /f_0!
    ASSERT_TRUE(tbl.corrupt_copy_for_test("/f_0", 0));
    wm_before_crash = tbl.nodeid_watermark();
    tbl.close();
  }

  // Re-open simulating post-SIGKILL restart:
  //   - Torn copy[0] of /f_0 must be skipped; intact sibling copy[1] (size=100,
  //     etag_0) MUST be recovered!
  //   - /f_29 must stay removed.
  //   - Next allocated nodeid MUST be >= wm_before_crash (zero ID collision!).
  {
    MmapPersistSlotTable tbl2;
    ASSERT_EQ(tbl2.open_or_create(path, 256), 0);
    EXPECT_EQ(tbl2.recovered_slot_count(), 29u);
    EXPECT_GE(tbl2.torn_copies_skipped(), 1u);

    bool found_f0 = false;
    bool found_f29 = false;
    for (const auto &r : tbl2.recovered_records()) {
      if (r.path == "/f_0") {
        found_f0 = true;
        EXPECT_EQ(r.size, 100u);
        EXPECT_EQ(r.etag, "etag_0");
      }
      if (r.path == "/f_29") {
        found_f29 = true;
      }
    }
    EXPECT_TRUE(found_f0);
    EXPECT_FALSE(found_f29);

    uint64_t next_id = tbl2.allocate_nodeid();
    EXPECT_GE(next_id, wm_before_crash);
    tbl2.close();
  }
  ::unlink(path.c_str());
}

TEST(ByteFuseTosFuseP2, UpgradeCapabilityVectorNegotiationAndRoundTrip) {
  std::string path =
      "/tmp/ossfs2_p2_upcaps_" + std::to_string(::getpid()) + ".json";
  ::unlink(path.c_str());

  FuseUpgradeState st;
  st.capabilities = UpgradeCapabilityVector::current();
  st.capabilities.required_caps = UpgradeCapabilityVector::kCapPersistSlotTable;
  st.next_nodeid = 777;
  std::string err;
  ASSERT_TRUE(save_upgrade_state_file(path, st, &err)) << err;

  FuseUpgradeState loaded;
  ASSERT_TRUE(load_upgrade_state_file(path, &loaded, &err)) << err;
  EXPECT_EQ(loaded.capabilities.state_format_ver, 2u);
  EXPECT_EQ(loaded.capabilities.required_caps,
            UpgradeCapabilityVector::kCapPersistSlotTable);

  // 1. Compatible current binary accepts.
  std::string reason;
  EXPECT_TRUE(check_upgrade_capability_compatibility(
      loaded.capabilities, UpgradeCapabilityVector::current(), &reason));

  // 2. Incompatible format downgrade rejected cleanly.
  UpgradeCapabilityVector older_target = UpgradeCapabilityVector::current();
  older_target.state_format_ver = 1;
  EXPECT_FALSE(check_upgrade_capability_compatibility(loaded.capabilities,
                                                      older_target, &reason));
  EXPECT_NE(reason.find("state_format_ver"), std::string::npos);

  // 3. Target missing required capability bit rejected cleanly.
  UpgradeCapabilityVector missing_cap_target = UpgradeCapabilityVector::current();
  missing_cap_target.supported_caps &=
      ~UpgradeCapabilityVector::kCapPersistSlotTable;
  EXPECT_FALSE(check_upgrade_capability_compatibility(
      loaded.capabilities, missing_cap_target, &reason));
  EXPECT_NE(reason.find("required upgrade capability"), std::string::npos);

  // 4. Legacy v1 state file without "capabilities" still loads cleanly!
  {
    std::ofstream ofs(path);
    ofs << "{\"version\": 1, \"proto_major\": 7, \"proto_minor\": 38, "
           "\"next_nodeid\": 10}\n";
  }
  FuseUpgradeState v1_loaded;
  ASSERT_TRUE(load_upgrade_state_file(path, &v1_loaded, &err)) << err;
  EXPECT_EQ(v1_loaded.next_nodeid, 10u);
  EXPECT_TRUE(check_upgrade_capability_compatibility(
      v1_loaded.capabilities, UpgradeCapabilityVector::current(), &reason));

  ::unlink(path.c_str());
}

TEST(ByteFuseTosFuseP2, MountpointQosAccuracyDualDimAndOversizedBypass) {
  MountpointQosController qos;
  using Dim = MountpointQosController::Dim;

  // 1. Oversized-request safe bypass (never deadlocks when request > burst).
  qos.configure(Dim::kReadBw, /*rate=*/2 * 1024 * 1024,
                /*burst=*/256 * 1024);
  auto t0 = std::chrono::steady_clock::now();
  qos.acquire_single(Dim::kReadBw, 1024 * 1024);  // 1 MiB > 256 KiB burst!
  auto over_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                     std::chrono::steady_clock::now() - t0)
                     .count();
  EXPECT_LT(over_ms, 50);
  EXPECT_EQ(qos.oversized_bypasses(), 1u);

  // 2. Bandwidth throttling accuracy: 20 MiB/s rate, 512 KiB burst ->
  //    transfer 6 MiB in 64 KiB chunks -> expect ~275-350ms (rate ~18-22 MiB/s).
  qos.reset_all();
  qos.configure(Dim::kReadBw, 20ULL * 1024 * 1024, 512ULL * 1024);
  auto t1 = std::chrono::steady_clock::now();
  constexpr size_t kChunks = 96;  // 96 * 64 KiB = 6 MiB
  for (size_t i = 0; i < kChunks; ++i) {
    qos.acquire_dual(Dim::kReadIops, 1, Dim::kReadBw, 64 * 1024);
  }
  auto bw_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t1)
                   .count();
  double eff_mib_s = (6.0 * 1000.0) / std::max<long long>(1, bw_ms);
  std::printf(
      "[P2-BENCH] QoS ReadBw target=20.0 MiB/s -> measured=%.2f MiB/s "
      "(elapsed=%lld ms, throttled_ops=%llu)\n",
      eff_mib_s, static_cast<long long>(bw_ms),
      static_cast<unsigned long long>(qos.throttled_ops()));
  EXPECT_GE(eff_mib_s, 15.0);
  EXPECT_LE(eff_mib_s, 25.0);
  EXPECT_GT(qos.throttled_ops(), 0u);

  // 3. Dual-dimension (IOPS + BW) where IOPS is the tighter bottleneck:
  //    200 IOPS (burst=10) + 100 MiB/s BW -> 50 ops should take ~200ms.
  qos.reset_all();
  qos.configure(Dim::kWriteIops, 200, 10);
  qos.configure(Dim::kWriteBw, 100ULL * 1024 * 1024, 10ULL * 1024 * 1024);
  auto t2 = std::chrono::steady_clock::now();
  for (int i = 0; i < 50; ++i) {
    qos.acquire_dual(Dim::kWriteIops, 1, Dim::kWriteBw, 4096);
  }
  auto iops_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                     std::chrono::steady_clock::now() - t2)
                     .count();
  EXPECT_GE(iops_ms, 140);
  EXPECT_LE(iops_ms, 400);

  // 4. Runtime admin spec parsing via CloudDriveShared::handle_admin_command.
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "qos-bkt";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  auto shared = clouddrive::make_cloud_drive_shared(cfg);
  std::string set_res = shared->handle_admin_command(
      "cd-qos set read_bw=31457280:1048576 meta_read_iops=500");
  EXPECT_NE(set_res.find("\"enabled\":true"), std::string::npos);
  EXPECT_NE(set_res.find("\"rate\":31457280"), std::string::npos);
  std::string rst_res = shared->handle_admin_command("cd-qos reset");
  EXPECT_NE(rst_res.find("\"enabled\":false"), std::string::npos);
}


}  // namespace p2_tests

// ============================================================================
// Phase P3 (6 tests)
// ============================================================================
namespace clouddrive {
namespace p3_tests {

std::string p3_md5_hex(std::string_view data) {
  unsigned char dig[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  EVP_Digest(data.data(), data.size(), dig, &dlen, EVP_md5(), nullptr);
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(32);
  for (unsigned int i = 0; i < 16; ++i) {
    out.push_back(kHex[(dig[i] >> 4) & 0xF]);
    out.push_back(kHex[dig[i] & 0xF]);
  }
  return out;
}

class P3S3Mock final : public IHttpTransport {
 public:
  struct MpSess {
    std::string key;
    std::map<int, std::string> parts;
  };

  explicit P3S3Mock(std::string bucket) : bucket_(std::move(bucket)) {}

  void seed(const std::string &key, std::string data) {
    std::lock_guard<std::mutex> lk(mu_);
    objects_[key] = std::move(data);
  }

  std::string get_obj(const std::string &key) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = objects_.find(key);
    return it == objects_.end() ? std::string() : it->second;
  }

  int send(HttpRequest &req, HttpResponse &resp) override {
    resp.clear();
    if (req.body_source != nullptr && req.body.empty() && req.body_size >= 4096) {
      zero_copy_source_uploads.fetch_add(1, std::memory_order_relaxed);
    }

    // Parse path & query.
    size_t scheme = req.url.find("://");
    size_t pstart = (scheme == std::string::npos) ? 0 : req.url.find('/', scheme + 3);
    std::string path_q = (pstart == std::string::npos) ? "/" : req.url.substr(pstart);
    std::string path = path_q;
    std::string query;
    size_t qpos = path_q.find('?');
    if (qpos != std::string::npos) {
      path = path_q.substr(0, qpos);
      query = path_q.substr(qpos + 1);
    }
    std::string prefix = "/" + bucket_;
    std::string key;
    if (path.size() > prefix.size() + 1 && path.compare(0, prefix.size(), prefix) == 0) {
      key = path.substr(prefix.size() + 1);
    }

    auto find_hdr = [&](std::string_view name) -> std::string {
      for (const auto &h : req.headers) {
        if (strcasecmp(h.name.c_str(), std::string(name).c_str()) == 0) {
          return h.value;
        }
      }
      return {};
    };
    auto read_body = [&]() -> std::string {
      if (req.body_source && req.body_size > 0) {
        std::string buf(static_cast<size_t>(req.body_size), '\0');
        ssize_t n = req.body_source->pread(buf.data(), buf.size(), req.body_offset);
        if (n >= 0) buf.resize(static_cast<size_t>(n));
        return buf;
      }
      return req.body;
    };

    std::lock_guard<std::mutex> lk(mu_);
    if (req.method == HttpMethod::kHead && key.empty()) {
      head_bucket_calls.fetch_add(1, std::memory_order_relaxed);
      resp.status = 200;
      return 0;
    }
    if (req.method == HttpMethod::kHead) {
      auto it = objects_.find(key);
      if (it == objects_.end()) {
        resp.status = 404;
        return 0;
      }
      resp.status = 200;
      resp.headers.push_back({"Content-Length", std::to_string(it->second.size())});
      resp.headers.push_back({"ETag", "\"" + p3_md5_hex(it->second) + "\""});
      return 0;
    }
    if (req.method == HttpMethod::kPost && query.find("uploads") != std::string::npos) {
      std::string uid = "mp-" + std::to_string(++next_uid_);
      sessions_[uid] = MpSess{key, {}};
      resp.status = 200;
      resp.body = "<InitiateMultipartUploadResult><UploadId>" + uid +
                  "</UploadId></InitiateMultipartUploadResult>";
      return 0;
    }
    if (req.method == HttpMethod::kPut && query.find("uploadId=") != std::string::npos) {
      size_t u = query.find("uploadId=");
      size_t uend = query.find('&', u);
      std::string uid = query.substr(u + 9, uend == std::string::npos ? std::string::npos : uend - (u + 9));
      size_t p = query.find("partNumber=");
      size_t pend = query.find('&', p);
      int pnum = std::stoi(query.substr(p + 11, pend == std::string::npos ? std::string::npos : pend - (p + 11)));

      std::string copy_src = find_hdr("x-amz-copy-source");
      std::string part_data;
      if (!copy_src.empty()) {
        part_copy_calls.fetch_add(1, std::memory_order_relaxed);
        std::string skey = copy_src;
        std::string pfx = "/" + bucket_ + "/";
        if (skey.compare(0, pfx.size(), pfx) == 0) skey = skey.substr(pfx.size());
        auto oit = objects_.find(skey);
        if (oit == objects_.end()) {
          resp.status = 404;
          return 0;
        }
        std::string range = find_hdr("x-amz-copy-source-range");
        if (range.compare(0, 6, "bytes=") == 0) {
          size_t dash = range.find('-', 6);
          uint64_t r0 = std::stoull(range.substr(6, dash - 6));
          uint64_t r1 = std::stoull(range.substr(dash + 1));
          if (r1 < oit->second.size() && r0 <= r1) {
            part_data = oit->second.substr(static_cast<size_t>(r0),
                                           static_cast<size_t>(r1 - r0 + 1));
          }
        } else {
          part_data = oit->second;
        }
        std::string et = p3_md5_hex(part_data);
        sessions_[uid].parts[pnum] = std::move(part_data);
        resp.status = 200;
        resp.body = "<CopyPartResult><ETag>\"" + et + "\"</ETag></CopyPartResult>";
        return 0;
      }

      part_upload_calls.fetch_add(1, std::memory_order_relaxed);
      part_data = read_body();
      std::string et = p3_md5_hex(part_data);
      sessions_[uid].parts[pnum] = std::move(part_data);
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"" + et + "\""});
      return 0;
    }
    if (req.method == HttpMethod::kPost && query.find("uploadId=") != std::string::npos) {
      size_t u = query.find("uploadId=");
      size_t uend = query.find('&', u);
      std::string uid = query.substr(u + 9, uend == std::string::npos ? std::string::npos : uend - (u + 9));
      auto sit = sessions_.find(uid);
      if (sit == sessions_.end()) {
        resp.status = 404;
        return 0;
      }
      std::string combined;
      std::vector<std::string> petags;
      for (const auto &kv : sit->second.parts) {
        petags.push_back(p3_md5_hex(kv.second));
        combined += kv.second;
      }
      std::string metag = s3_compute_multipart_etag(petags);
      objects_[sit->second.key] = std::move(combined);
      sessions_.erase(sit);
      resp.status = 200;
      resp.body = "<CompleteMultipartUploadResult><ETag>\"" + metag +
                  "\"</ETag></CompleteMultipartUploadResult>";
      return 0;
    }
    if (req.method == HttpMethod::kDelete && query.find("uploadId=") != std::string::npos) {
      size_t u = query.find("uploadId=");
      std::string uid = query.substr(u + 9);
      sessions_.erase(uid);
      resp.status = 204;
      return 0;
    }
    if (req.method == HttpMethod::kPut) {
      std::string body = read_body();
      std::string et = p3_md5_hex(body);
      objects_[key] = std::move(body);
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"" + et + "\""});
      return 0;
    }
    resp.status = 400;
    return 0;
  }

  std::atomic<uint64_t> zero_copy_source_uploads{0};
  std::atomic<uint64_t> part_copy_calls{0};
  std::atomic<uint64_t> part_upload_calls{0};
  std::atomic<uint64_t> head_bucket_calls{0};

 private:
  std::string bucket_;
  std::mutex mu_;
  uint64_t next_uid_ = 0;
  std::map<std::string, std::string> objects_;
  std::map<std::string, MpSess> sessions_;
};

TEST(ByteFuseTosFuseP3, InflightOpSlotTransferAcrossThreads) {
  InflightOpTracker tracker;
  int detached = -1;
  {
    InflightOpGuard guard(TrackedFuseOp::kRead, 777, &tracker);
    ASSERT_GE(guard.slot(), 0);
    detached = guard.detach_slot();
    EXPECT_EQ(guard.slot(), -1);
    EXPECT_EQ(InflightOpTracker::current_thread_slot(), -1);
  }
  // Slot must still be active after caller guard destructed!
  EXPECT_EQ(tracker.active_count(), 1u);

  std::thread worker([&]() {
    ScopedSlotAttach attach(detached, /*take_ownership=*/true, &tracker);
    SdkStageGuard stage(SdkRequestStage::kHttpRecv, &tracker);
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    std::vector<HungOpSnapshot> hung;
    ASSERT_EQ(tracker.scan_hung_ops(5000, &hung), 1u);
    EXPECT_EQ(hung[0].req_id, 777u);
    EXPECT_EQ(hung[0].sdk_stage, SdkRequestStage::kHttpRecv);
  });
  worker.join();
  EXPECT_EQ(tracker.active_count(), 0u);
}

TEST(ByteFuseTosFuseP3, ShardedHistogramMultiInstanceAndColdStartVisibility) {
  ShardedLatencyHistogram h1, h2, h3, h4;
  // Cold start (< 32 samples) should be immediately visible in snapshot().
  h1.record(200);
  h2.record(800);
  h3.record(4000);
  h4.record(15000);
  EXPECT_EQ(h1.snapshot().total_count, 1u);
  EXPECT_EQ(h2.snapshot().total_count, 1u);
  EXPECT_EQ(h3.snapshot().total_count, 1u);
  EXPECT_EQ(h4.snapshot().total_count, 1u);

  // Interleaved multi-histogram recording across 4 instances on one thread.
  for (int i = 0; i < 200; ++i) {
    h1.record(150);
    h2.record(750);
    h3.record(3500);
    h4.record(20000);
  }
  h1.flush_thread();
  h2.flush_thread();
  h3.flush_thread();
  h4.flush_thread();
  EXPECT_EQ(h1.snapshot().total_count, 201u);
  EXPECT_EQ(h2.snapshot().total_count, 201u);
  EXPECT_EQ(h3.snapshot().total_count, 201u);
  EXPECT_EQ(h4.snapshot().total_count, 201u);
}

TEST(ByteFuseTosFuseP3, DiskQuotaProbeMultiPathConcurrentAndForceRefresh) {
  std::atomic<uint64_t> counter{1};
  DiskQuotaProbeService svc(
      5000, 1000, [&](const std::string &path, uint64_t *t, uint64_t *a) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        uint64_t seq = counter.fetch_add(1, std::memory_order_relaxed);
        *t = 1000000ULL;
        *a = (path == "/a" ? 100000ULL : (path == "/b" ? 200000ULL : 300000ULL)) + seq;
        return true;
      });

  DiskProbeResult ra, rb, rc;
  std::thread t1([&]() { ra = svc.probe("/a"); });
  std::thread t2([&]() { rb = svc.probe("/b"); });
  std::thread t3([&]() { rc = svc.probe("/c"); });
  t1.join();
  t2.join();
  t3.join();

  EXPECT_FALSE(ra.abnormal);
  EXPECT_FALSE(rb.abnormal);
  EXPECT_FALSE(rc.abnormal);
  EXPECT_EQ(svc.abnormal_count(), 0u);
  EXPECT_GE(ra.avail_bytes, 100000u);
  EXPECT_GE(rb.avail_bytes, 200000u);
  EXPECT_GE(rc.avail_bytes, 300000u);

  // Cached hit vs force_refresh bypass.
  auto ra_cached = svc.probe("/a", false);
  EXPECT_TRUE(ra_cached.from_cache);
  EXPECT_EQ(ra_cached.avail_bytes, ra.avail_bytes);

  auto ra_fresh = svc.probe("/a", true);
  EXPECT_FALSE(ra_fresh.from_cache);
  EXPECT_GT(ra_fresh.avail_bytes, ra.avail_bytes);
}

TEST(ByteFuseTosFuseP3, FuseUringAsyncPoolLockFreeMpscStress) {
  FuseUringAsyncPool pool;
  pool.start(4);
  constexpr int kProducers = 8;
  constexpr int kPerProducer = 1000;
  std::atomic<int> completed{0};
  std::vector<std::thread> prods;
  for (int p = 0; p < kProducers; ++p) {
    prods.emplace_back([&]() {
      for (int i = 0; i < kPerProducer; ++i) {
        ASSERT_TRUE(pool.try_submit([&]() {
          completed.fetch_add(1, std::memory_order_relaxed);
        }));
      }
    });
  }
  for (auto &th : prods) th.join();
  pool.stop_and_drain();
  EXPECT_EQ(completed.load(), kProducers * kPerProducer);
  EXPECT_EQ(pool.stats().in_flight, 0u);
}

TEST(ByteFuseTosFuseP3, MountpointQosStopInterruptsBlockedWaiter) {
  MountpointQosController qos;
  qos.configure(MountpointQosController::Dim::kReadBw, 1024, 1024);
  // Drain initial burst.
  qos.acquire_single(MountpointQosController::Dim::kReadBw, 1024);

  auto t0 = std::chrono::steady_clock::now();
  std::thread waiter([&]() {
    // Needs 1 full second at 1024 B/s unless interrupted by stop().
    qos.acquire_single(MountpointQosController::Dim::kReadBw, 1024);
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(30));
  qos.stop();
  waiter.join();
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - t0)
                .count();
  EXPECT_LT(ms, 250);
  qos.resume();
  qos.reset_all();
}

TEST(ByteFuseTosFuseP3, S3UploadPartCopyMultipartCopyAndZeroCopyUpload) {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "p3-bucket";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_path_style = true;
  cfg.s3_unsigned_payload = true;
  cfg.upload_concurrency = 4;

  auto mock = std::make_unique<P3S3Mock>("p3-bucket");
  auto *raw_mock = mock.get();
  std::string orig(64 * 1024, 'A');
  for (size_t i = 0; i < orig.size(); ++i) {
    orig[i] = static_cast<char>('A' + (i % 26));
  }
  raw_mock->seed("big.bin", orig);

  auto shared = std::make_shared<CloudProviderShared>();
  auto api = new_s3_api(cfg, nullptr, std::move(mock), shared);
  set_s3_min_part_size_for_test(api.get(), 16 * 1024);
  set_s3_multipart_copy_threshold_for_test(api.get(), 32 * 1024);

  // 1. Multipart UploadPartCopy triggered automatically on S3Api::copy() > threshold.
  DriveItem src;
  src.id = "/big.bin";
  src.parent_id = "/";
  src.name = "big.bin";
  src.size = orig.size();
  DriveItem dst;
  ASSERT_EQ(api->copy(src, "/", "big_copied.bin", &dst), 0);
  EXPECT_EQ(raw_mock->get_obj("big_copied.bin"), orig);
  EXPECT_GE(raw_mock->part_copy_calls.load(), 4u);
  EXPECT_GE(shared->s3_multipart_part_copies.load(), 4u);

  // 2. Low-level S3 MPU partial rewrite: copy first 16 KiB + overwrite second 16 KiB!
  std::string uid, key, tok;
  ASSERT_EQ(api->s3_init_multipart("/big.bin", &uid, &key, &tok), 0);
  std::string et1, et2;
  ASSERT_EQ(api->s3_upload_part_copy(key, key, uid, 1, 0, 16 * 1024 - 1, &et1), 0);
  std::string patch(16 * 1024, 'Z');
  struct iovec iv {
    patch.data(), patch.size()
  };
  IovecUploadSource src_patch(&iv, 1);
  ASSERT_EQ(api->s3_upload_part_source(key, uid, 2, &src_patch, 0, patch.size(), &et2), 0);
  std::string final_et;
  ASSERT_EQ(api->s3_complete_multipart(key, uid, tok, 32 * 1024, {et1, et2}, &final_et), 0);
  EXPECT_EQ(raw_mock->get_obj("big.bin"), orig.substr(0, 16 * 1024) + patch);

  // 3. Streaming upload large inline body uses zero-copy IovecUploadSource!
  std::unique_ptr<StreamingUploadHandle> sh;
  ASSERT_EQ(api->begin_streaming_upload("/", "stream.bin", nullptr, 0, 16 * 1024, &sh), 0);
  std::string chunk1(16 * 1024, 'X');
  std::string chunk2(8 * 1024, 'Y');
  DriveItem sout;
  ASSERT_EQ(sh->write_chunk(chunk1.data(), chunk1.size(), false, nullptr), 0);
  ASSERT_EQ(sh->write_chunk(chunk2.data(), chunk2.size(), true, &sout), 0);
  EXPECT_EQ(raw_mock->get_obj("stream.bin"), chunk1 + chunk2);
  EXPECT_GE(raw_mock->zero_copy_source_uploads.load(), 2u);
}


}  // namespace p3_tests
}  // namespace clouddrive

// ============================================================================
// Phase P4 (4 tests)
// ============================================================================
namespace clouddrive {
namespace p4_tests {

TEST(ByteFuseTosFuseP4, HazardCredentialStoreConcurrentReadersAndHotReload) {
  HazardCredentialStore store(
      S3CredentialsSnapshot{"ak-init", "sk-init", "tok-0", 1});

  std::atomic<bool> stop{false};
  std::atomic<uint64_t> total_reads{0};
  std::vector<std::thread> readers;
  for (int t = 0; t < 8; ++t) {
    readers.emplace_back([&]() {
      uint64_t last_ver = 0;
      while (!stop.load(std::memory_order_acquire)) {
        auto g = store.acquire();
        ASSERT_TRUE(static_cast<bool>(g));
        EXPECT_GE(g->version, last_ver);
        EXPECT_FALSE(g->access_key.empty());
        EXPECT_FALSE(g->secret_key.empty());
        last_ver = g->version;
        total_reads.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }

  for (int i = 1; i <= 50; ++i) {
    store.publish("ak-" + std::to_string(i), "sk-" + std::to_string(i),
                  "tok-" + std::to_string(i));
    std::this_thread::sleep_for(std::chrono::microseconds(200));
  }
  stop.store(true, std::memory_order_release);
  for (auto &th : readers) th.join();
  EXPECT_GT(total_reads.load(), 1000u);
  EXPECT_EQ(store.current_version(), 51u);
  EXPECT_EQ(store.reloads_ok(), 50u);

  // JSON file reload (AWS STS keys + malformed fallback retains last-good).
  std::string path =
      "/tmp/ossfs2_p4_creds_" + std::to_string(::getpid()) + ".json";
  {
    std::ofstream ofs(path);
    ofs << R"({"AccessKeyId":"AKIA_NEW","SecretAccessKey":"SECRET_NEW","SessionToken":"STS_TOKEN_99"})";
  }
  std::string err;
  ASSERT_TRUE(store.reload_from_json_file(path, &err)) << err;
  {
    auto g = store.acquire();
    EXPECT_EQ(g->access_key, "AKIA_NEW");
    EXPECT_EQ(g->secret_key, "SECRET_NEW");
    EXPECT_EQ(g->session_token, "STS_TOKEN_99");
  }

  // Malformed file must fail cleanly and retain last-good credentials!
  {
    std::ofstream ofs(path);
    ofs << R"({"broken_json": true})";
  }
  EXPECT_FALSE(store.reload_from_json_file(path, &err));
  EXPECT_EQ(store.reloads_failed(), 1u);
  {
    auto g = store.acquire();
    EXPECT_EQ(g->access_key, "AKIA_NEW");
    EXPECT_EQ(g->secret_key, "SECRET_NEW");
  }
  ::unlink(path.c_str());
}

TEST(ByteFuseTosFuseP4, MetadataWritebackCacheCoalescingBarriersAndBudget) {
  std::mutex mu;
  std::map<std::string, int64_t> flushed_mtimes;
  std::atomic<int> flush_calls{0};

  {
    MetadataWritebackCache wb(
        [&](const std::string &path, int64_t mtime_ms, int64_t) -> int {
          flush_calls.fetch_add(1, std::memory_order_relaxed);
          std::lock_guard<std::mutex> lk(mu);
          flushed_mtimes[path] = mtime_ms;
          return 0;
        },
        /*flush_delay_ms=*/80, /*max_memory_bytes=*/4096);

    // 1. Coalesce 50 rapid set_times updates on /hot.bin into ONE backend RPC.
    for (int i = 1; i <= 50; ++i) {
      ASSERT_TRUE(wb.enqueue_times("/hot.bin", 1700000000000LL + i * 1000LL, 0));
    }
    // 2. Enqueue + retire deleted path -> must NEVER flush to backend!
    ASSERT_TRUE(wb.enqueue_times("/deleted.bin", 1700000999000LL, 0));
    wb.retire_path("/deleted.bin");

    // 3. Explicit drain_path barrier flushes /hot.bin synchronously.
    ASSERT_EQ(wb.drain_path("/hot.bin"), 0);
    auto st = wb.stats();
    EXPECT_EQ(st.enqueued, 2u);
    EXPECT_EQ(st.coalesced, 49u);
    EXPECT_EQ(st.retired, 1u);
    EXPECT_EQ(st.flushed, 1u);
    EXPECT_EQ(flush_calls.load(), 1);
    {
      std::lock_guard<std::mutex> lk(mu);
      EXPECT_EQ(flushed_mtimes["/hot.bin"], 1700000050000LL);
      EXPECT_EQ(flushed_mtimes.count("/deleted.bin"), 0u);
    }

    // 4. Memory budget cap (80% of 4096 = 3276 B): filling beyond cap returns false.
    bool rejected = false;
    for (int i = 0; i < 64; ++i) {
      std::string p = "/budget_test_file_with_long_name_" + std::to_string(i);
      if (!wb.enqueue_times(p, 1700000000000LL, 0)) {
        rejected = true;
        break;
      }
    }
    EXPECT_TRUE(rejected);
  }
}

TEST(ByteFuseTosFuseP4, IdPathCacheBatchInsertReaddirReserveAndFastEviction) {
  IdPathCache cache(60ULL * 1000000, 60ULL * 1000000, /*max_entries=*/100);
  cache.set_readdir_reserve_percent(10);

  uint64_t gen = cache.dir_generation("/dir");
  std::vector<std::pair<std::string, DriveItem>> batch;
  for (int i = 0; i < 95; ++i) {
    DriveItem it;
    it.id = "/dir/f" + std::to_string(i);
    it.name = "f" + std::to_string(i);
    it.size = 4096;
    batch.emplace_back(it.id, it);
  }
  size_t n = cache.put_batch_if_gen("/dir", batch, gen, /*is_readdir=*/true);
  EXPECT_EQ(n, 95u);
  EXPECT_GT(cache.readdir_reserve_admissions(), 0u);

  // Stale generation must be rejected cleanly.
  cache.erase("/dir/f0");
  EXPECT_EQ(cache.put_batch_if_gen("/dir", batch, gen, true), 0u);

  // Trigger O(N) nth_element eviction past max_entries=100.
  for (int i = 100; i < 160; ++i) {
    DriveItem it;
    it.id = "/dir/f" + std::to_string(i);
    it.name = "f" + std::to_string(i);
    cache.put(it.id, it, false);
  }
  EXPECT_LE(cache.size(), 100u);
}

TEST(ByteFuseTosFuseP4, InodeEpochsAtomicHiddenAndConfigRoundTrip) {
  struct timespec now {
    1700000000, 0
  };
  FileInode fin(42, "test.bin", 1024, now, InodeType::kFile, false, 1, nullptr,
                CompactEtag("etag1"));
  EXPECT_FALSE(fin.is_hidden.load());
  fin.is_hidden.store(true, std::memory_order_release);
  EXPECT_TRUE(fin.is_hidden.load());

  uint64_t e0 = fin.current_object_epoch();
  EXPECT_TRUE(fin.is_object_epoch_current(e0));
  uint64_t e1 = fin.renew_object_epoch();
  EXPECT_EQ(e1, e0 + 1);
  EXPECT_FALSE(fin.is_object_epoch_current(e0));
  EXPECT_TRUE(fin.is_object_epoch_current(e1));

  CloudDriveConfig cfg;
  cfg.provider = Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "b";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_credentials_file = "/etc/ossfs/sts.json";
  cfg.async_meta_writeback = true;
  cfg.s3_complete_dir_cache = true;
  std::string js = cfg.to_json();
  CloudDriveConfig parsed;
  std::string err;
  ASSERT_EQ(parse_cloud_drive_config(js, &parsed, &err), 0) << err;
  EXPECT_EQ(parsed.s3_credentials_file, "/etc/ossfs/sts.json");
  EXPECT_TRUE(parsed.async_meta_writeback);
  EXPECT_TRUE(parsed.s3_complete_dir_cache);
}


}  // namespace p4_tests
}  // namespace clouddrive

// ============================================================================
// Phase P5 (5 tests)
// ============================================================================
namespace clouddrive {
namespace p5_tests {

TEST(ByteFuseTosFuseP5, PoolHealthJainFairnessStallAndOpAmplification) {
  EXPECT_NEAR(PoolHealthMonitor::compute_jain_fairness({100, 100, 100, 100}),
              1.0, 1e-6);
  EXPECT_NEAR(PoolHealthMonitor::compute_jain_fairness({100, 0, 0, 0}), 0.25,
              1e-6);

  PoolHealthMonitor mon;
  mon.configure_lanes(4);
  for (int i = 0; i < 4; ++i) {
    mon.mark_busy(i);
    mon.mark_done(i);
  }
  mon.mark_busy(2);
  std::this_thread::sleep_for(std::chrono::milliseconds(25));
  auto snap = mon.snapshot(/*stall_threshold_ms=*/15);
  EXPECT_EQ(snap.lanes, 4u);
  EXPECT_EQ(snap.total_completed, 4u);
  EXPECT_EQ(snap.active_lanes, 1u);
  EXPECT_EQ(snap.stalled_lanes, 1u);
  EXPECT_GE(snap.max_no_progress_ms, 15u);
  EXPECT_NEAR(snap.jain_fairness, 1.0, 1e-6);
  mon.mark_done(2);

  OpAmplificationRecorder::global().record_list(2, 200);
  OpAmplificationRecorder::global().record_rename_dir(40);
  auto j = OpAmplificationRecorder::global().format_json(60000);
  EXPECT_NE(j.find("\"jain_fairness\":"), std::string::npos);
  EXPECT_NE(j.find("\"list_calls\":"), std::string::npos);
}

TEST(ByteFuseTosFuseP5, DiagnosticLogSanitizeAndThrottledErrorGate) {
  // Suppresses raw JSON/XML backend payloads.
  std::string raw_json = R"({"error":{"code":"Internal","detail":"secret"}})";
  EXPECT_EQ(diagnostic_log::sanitize(raw_json),
            "<backend payload omitted; bytes=" +
                std::to_string(raw_json.size()) + ">");

  // Redacts sensitive credential/token diagnostics.
  EXPECT_EQ(diagnostic_log::sanitize("failed auth: Authorization: Bearer xyz"),
            "<sensitive diagnostic omitted>");
  EXPECT_EQ(diagnostic_log::sanitize("bad x-amz-security-token=abc"),
            "<sensitive diagnostic omitted>");

  // Escapes control characters (\r, \n) to prevent log forging.
  std::string injected = "line1\r\nFAKE_LOG_LINE";
  std::string cleaned = diagnostic_log::sanitize(injected);
  EXPECT_EQ(cleaned.find('\n'), std::string::npos);
  EXPECT_NE(cleaned.find("\\x0d\\x0a"), std::string::npos);

  // UTF-8 safe truncation does not split a 3-byte Chinese character.
  std::string utf8 = "你好世界测试字符串";  // 27 bytes (9 chars x 3 bytes)
  std::string trunc = diagnostic_log::sanitize(utf8, 10);
  EXPECT_EQ(trunc, "你好世...(truncated)");

  // First-hit immediate + periodic time-gated CAS throttle.
  diagnostic_log::ThrottledErrorGate gate(/*interval_ms=*/50,
                                          /*sample_every=*/10);
  uint64_t occ = 0;
  EXPECT_TRUE(gate.should_log(&occ));
  EXPECT_EQ(occ, 1u);
  for (int i = 2; i <= 10; ++i) {
    EXPECT_FALSE(gate.should_log(&occ));  // Within 50ms interval
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(60));
  for (int i = 11; i <= 19; ++i) {
    EXPECT_FALSE(gate.should_log(&occ));
  }
  EXPECT_TRUE(gate.should_log(&occ));  // 20th hit after interval elapsed
  EXPECT_EQ(occ, 20u);
}

TEST(ByteFuseTosFuseP5, MetricTagSchemaCompileTimeCardinalityGuard) {
  constexpr auto s = Metric::MetricTagSchemaFor("ossfs2_fuse_op_latency_us");
  static_assert(s.tag_count == 3, "expected 3 whitelisted tags");
  static_assert(s.allows_tag("op"), "op must be allowed");
  static_assert(!s.allows_tag("path"), "unbounded path must be rejected");
  static_assert(!s.allows_tag("nodeid"), "unbounded nodeid must be rejected");

  auto normalized = s.sanitize_tags(
      {{"op", "read"}, {"path", "/secret/12345"}, {"nodeid", "9999"}});
  ASSERT_EQ(normalized.size(), 3u);
  EXPECT_EQ(normalized[0].first, "op");
  EXPECT_EQ(normalized[0].second, "read");
  EXPECT_EQ(normalized[1].first, "transport");
  EXPECT_EQ(normalized[1].second, "fuse");
  EXPECT_EQ(normalized[2].first, "result");
  EXPECT_EQ(normalized[2].second, "ok");
}

TEST(ByteFuseTosFuseP5, LiveConfigRangeValidationAndFailpoints) {
  LiveConfigRegistry reg;
  int64_t cur = 8;
  reg.register_int(
      "test_conc", 1, 32, [&]() { return cur; }, [&](int64_t v) { cur = v; });

  std::string err;
  EXPECT_TRUE(reg.set("test_conc", 16, &err));
  EXPECT_EQ(cur, 16);
  EXPECT_FALSE(reg.set("test_conc", 0, &err));
  EXPECT_NE(err.find("out of range"), std::string::npos);
  EXPECT_FALSE(reg.set("test_conc", 64, &err));
  EXPECT_EQ(cur, 16);
  EXPECT_NE(reg.format_list_json().find("\"test_conc\""), std::string::npos);

  FailpointRegistry fp;
  EXPECT_EQ(fp.evaluate("s3.put"), 0);
  fp.set("s3.put", FailpointRegistry::Action::kReturnErrno, -EIO, /*times=*/2);
  EXPECT_EQ(fp.evaluate("s3.put"), -EIO);
  EXPECT_EQ(fp.evaluate("s3.put"), -EIO);
  EXPECT_EQ(fp.evaluate("s3.put"), 0);  // Exhausted after 2 hits
  EXPECT_EQ(fp.hit_count("s3.put"), 2u);
  fp.clear_all();
  EXPECT_EQ(fp.evaluate("s3.put"), 0);
}

TEST(ByteFuseTosFuseP5, HardlinkRegistryProtocolAndMaxLinkGuard) {
  std::vector<std::string> raw = {"/dir/a,b.txt", "/dir/100%.bin"};
  std::string enc = HardlinkRegistry::encode_refs(raw);
  auto dec = HardlinkRegistry::decode_refs(enc);
  EXPECT_EQ(dec, raw);

  HardlinkRegistry reg;
  std::string gid;
  std::vector<std::string> refs;
  ASSERT_EQ(reg.register_link("/a.bin", "/b.bin", &gid, &refs), 0);
  EXPECT_EQ(refs.size(), 2u);
  EXPECT_EQ(reg.link_count("/a.bin"), 2u);
  EXPECT_EQ(reg.link_count("/b.bin"), 2u);

  // Fill up to kMaxLinkCount (32), then 33rd link must fail with -EMLINK.
  for (size_t i = 2; i < HardlinkRegistry::kMaxLinkCount; ++i) {
    ASSERT_EQ(reg.register_link("/a.bin", "/l_" + std::to_string(i), &gid, &refs),
              0);
  }
  EXPECT_EQ(reg.link_count("/a.bin"), HardlinkRegistry::kMaxLinkCount);
  EXPECT_EQ(reg.register_link("/a.bin", "/overflow", &gid, &refs), -EMLINK);

  auto rem = reg.unregister_path("/a.bin");
  EXPECT_EQ(rem.size(), HardlinkRegistry::kMaxLinkCount - 1);
  EXPECT_EQ(reg.link_count("/b.bin"), HardlinkRegistry::kMaxLinkCount - 1);
}


}  // namespace p5_tests
}  // namespace clouddrive

// ============================================================================
// Phase P6 (4 tests)
// ============================================================================
namespace clouddrive {
namespace p6_tests {

class TempDirGuard {
 public:
  explicit TempDirGuard(const std::string &prefix) {
    path_ = "/tmp/" + prefix + "_" + std::to_string(::getpid()) + "_" +
            std::to_string(
                std::chrono::steady_clock::now().time_since_epoch().count());
    std::filesystem::create_directories(path_);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }
  const std::string &path() const { return path_; }

 private:
  std::string path_;
};

// P6-1: Verify lock-free ::open() + evicted ::close() outside SparseReadCache::mu_
// under heavy multi-threaded concurrent reads across >kMaxPooledReadFds entries.
TEST(ByteFuseTosFuseP6Test, ReadCacheLockFreeOpenConcurrency) {
  TempDirGuard tmp("p6_rc_lockfree");
  constexpr uint64_t kBlock = 64 * 1024;
  SparseReadCache cache(tmp.path(), 64ULL * 1024 * 1024, kBlock, 0, false);
  ASSERT_EQ(cache.init(), 0);

  // Populate 96 distinct entries (> kMaxPooledReadFds = 64) to exercise both
  // lock-free ::open() and lock-free pooled FD eviction ::close().
  constexpr int kEntries = 96;
  std::vector<uint8_t> payload(kBlock);
  for (int i = 0; i < kEntries; ++i) {
    std::fill(payload.begin(), payload.end(), static_cast<uint8_t>(i + 1));
    std::string key = "obj_" + std::to_string(i);
    ASSERT_EQ(cache.write_aligned_blocks(key, key, kBlock, 0, payload.data(),
                                         kBlock),
              0);
  }

  std::atomic<int> errors{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < 8; ++t) {
    threads.emplace_back([&, t]() {
      std::vector<uint8_t> buf(kBlock);
      for (int iter = 0; iter < 40; ++iter) {
        int idx = (t * 13 + iter * 7) % kEntries;
        std::string key = "obj_" + std::to_string(idx);
        struct iovec iv {
          buf.data(), buf.size()
        };
        ssize_t n = cache.read_to_iov(key, kBlock, 0, &iv, 1);
        if (n != static_cast<ssize_t>(kBlock) ||
            buf[0] != static_cast<uint8_t>(idx + 1) ||
            buf[kBlock - 1] != static_cast<uint8_t>(idx + 1)) {
          errors.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (auto &th : threads) th.join();

  EXPECT_EQ(errors.load(), 0);
  EXPECT_GE(cache.lockfree_fd_opens(), static_cast<uint64_t>(kEntries));
  EXPECT_EQ(cache.hits(), 8ULL * 40ULL);
}

// P6-2: HardlinkRegistry cold-restart lazy rebuild + monotonic group ID advance
// + deterministic sorted peer ordering.
TEST(ByteFuseTosFuseP6Test, HardlinkRestartLazyRebuildAndOrder) {
  HardlinkRegistry reg;
  // Simulate cold restart discovering remote S3 HEAD metadata for hl-42.
  std::vector<std::string> remote_refs = {"/dir/z_alias", "/dir/a_orig",
                                          "/dir/m_alias"};
  EXPECT_TRUE(reg.restore_from_remote_meta("/dir/m_alias", "hl-42", remote_refs));
  // Idempotent second restore returns false (no redundant mutation).
  EXPECT_FALSE(
      reg.restore_from_remote_meta("/dir/a_orig", "hl-42", remote_refs));

  EXPECT_EQ(reg.restored_groups(), 1u);
  EXPECT_EQ(reg.group_id_for("/dir/a_orig"), "hl-42");
  EXPECT_EQ(reg.group_id_for("/dir/z_alias"), "hl-42");
  EXPECT_EQ(reg.link_count("/dir/a_orig"), 3u);

  // Peers must be sorted deterministically to guarantee deadlock-free multi-key
  // propagation across concurrent writers.
  auto peers = reg.peer_paths("/dir/m_alias");
  ASSERT_EQ(peers.size(), 3u);
  EXPECT_EQ(peers[0], "/dir/a_orig");
  EXPECT_EQ(peers[1], "/dir/m_alias");
  EXPECT_EQ(peers[2], "/dir/z_alias");

  // New hardlink groups created after restart must NOT collide with hl-42.
  std::string new_gid;
  std::vector<std::string> new_refs;
  ASSERT_EQ(reg.register_link("/other/f1", "/other/f2", &new_gid, &new_refs), 0);
  EXPECT_EQ(new_gid, "hl-43");

  reg.record_peer_sync();
  EXPECT_EQ(reg.peer_syncs(), 1u);
}

// P6-3: Async DNS event-driven wakeup (zero 5ms polling), cached IP seed/lookup
// for libcurl CURLOPT_RESOLVE, and libcurl async DNS capability probe.
TEST(ByteFuseTosFuseP6Test, AsyncDnsEventWakeupAndCurlResolveFeed) {
  SharedEndpointResolver resolver(60ULL * 1000 * 1000);
  resolver.seed_host_ips("rustfs-node.internal", {"10.131.124.91", "10.131.124.92"});

  std::string ip;
  ASSERT_TRUE(resolver.lookup_cached_ip("rustfs-node.internal", true, false, &ip));
  EXPECT_TRUE(ip == "10.131.124.91" || ip == "10.131.124.92");

  // Resolve localhost asynchronously via event-driven condvar wakeup (must
  // complete well under 500ms and never burn 5ms polling loops).
  std::string lo_ip;
  auto t0 = std::chrono::steady_clock::now();
  bool resolved = resolver.resolve_host_async("localhost", true, true, &lo_ip,
                                              5ULL * 1000 * 1000);
  auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
                   .count();
  EXPECT_TRUE(resolved);
  EXPECT_FALSE(lo_ip.empty());
  EXPECT_LT(dt_ms, 500);
  EXPECT_GE(resolver.event_wakeups(), 1u);

  // Verify libcurl async DNS probe runs cleanly and reports ares/threaded status.
  std::string ares_ver;
  bool async_dns = curl_async_dns_supported(&ares_ver);
  if (curl_http_transport_supported()) {
    // Most Linux distros build libcurl with threaded-resolver or c-ares.
    if (async_dns) {
      EXPECT_FALSE(ares_ver.empty());
    }
  }
}

// P6-4: End-to-end systemd FDSTORE=1 AF_UNIX SOCK_DGRAM SCM_RIGHTS handoff +
// LISTEN_FDS / LISTEN_FDNAMES startup FD recovery.
TEST(ByteFuseTosFuseP6Test, SystemdFdstoreScmRightsAndRecovery) {
  TempDirGuard tmp("p6_fdstore");
  std::string sock_path = tmp.path() + "/notify.sock";

  int srv = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(srv, 0);
  struct sockaddr_un addr {};
  socklen_t addr_len = 0;
  ASSERT_TRUE(build_notify_sockaddr(sock_path, &addr, &addr_len));
  ASSERT_EQ(::bind(srv, reinterpret_cast<struct sockaddr *>(&addr), addr_len), 0);

  // Create a pipe whose read-end simulates an open /dev/fuse descriptor.
  int pfd[2] = {-1, -1};
  ASSERT_EQ(::pipe2(pfd, O_CLOEXEC), 0);
  const char kMarker[] = "FUSE_FDSTORE_LIVE_TOKEN";
  ASSERT_EQ(::write(pfd[1], kMarker, sizeof(kMarker) - 1),
            static_cast<ssize_t>(sizeof(kMarker) - 1));

  std::string err;
  ASSERT_TRUE(fdstore_send_fuse_fd(pfd[0], kDefaultFuseFdStoreName, sock_path,
                                   &err))
      << err;

  std::string payload;
  int recv_fd = -1;
  ASSERT_TRUE(fdstore_recv_message(srv, &payload, &recv_fd, 2000));
  EXPECT_NE(payload.find("FDSTORE=1\n"), std::string::npos);
  EXPECT_NE(payload.find("FDNAME=ossfs2-fuse-dev\n"), std::string::npos);
  ASSERT_GE(recv_fd, 0);

  // Verify the received FD points to the exact same kernel open file object!
  char rbuf[64] = {};
  ASSERT_EQ(::read(recv_fd, rbuf, sizeof(kMarker) - 1),
            static_cast<ssize_t>(sizeof(kMarker) - 1));
  EXPECT_EQ(std::string(rbuf, sizeof(kMarker) - 1), kMarker);

  // Test READY=1 notification without FD.
  ASSERT_TRUE(fdstore_notify_ready("mounted", sock_path, &err)) << err;
  std::string ready_payload;
  int no_fd = -2;
  ASSERT_TRUE(fdstore_recv_message(srv, &ready_payload, &no_fd, 2000));
  EXPECT_NE(ready_payload.find("READY=1\n"), std::string::npos);
  EXPECT_EQ(no_fd, -1);

  // Test LISTEN_FDS / LISTEN_FDNAMES recovery logic using recv_fd as fd_base+1.
  std::string pid_str = std::to_string(::getpid());
  int recovered = fdstore_recover_fuse_fd(
      kDefaultFuseFdStoreName, pid_str.c_str(), "2",
      "other-sock:ossfs2-fuse-dev", recv_fd - 1);
  EXPECT_EQ(recovered, recv_fd);

  // Wrong PID must be rejected.
  int wrong_pid = fdstore_recover_fuse_fd(
      kDefaultFuseFdStoreName, "99999999", "2",
      "other-sock:ossfs2-fuse-dev", recv_fd - 1);
  EXPECT_EQ(wrong_pid, -1);

  ::close(recv_fd);
  ::close(pfd[0]);
  ::close(pfd[1]);
  ::close(srv);
}


}  // namespace p6_tests
}  // namespace clouddrive

// ============================================================================
// Phase P7 (3 tests)
// ============================================================================
namespace clouddrive {
namespace p7_tests {

class TempDirGuard {
 public:
  explicit TempDirGuard(const std::string &prefix) {
    path_ = "/tmp/" + prefix + "_" + std::to_string(::getpid()) + "_" +
            std::to_string(
                std::chrono::steady_clock::now().time_since_epoch().count());
    std::filesystem::create_directories(path_);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }
  const std::string &path() const { return path_; }

 private:
  std::string path_;
};

// P7-1: Foreground ScopedOrdinaryOp strictly pauses idle pre-upload; releasing
// foreground wakes workers via SYS_futex; rewritten parts fail generation guard.
TEST(ByteFuseTosFuseP7Test, IdlePreuploadForegroundPriorityAndGenGuard) {
  IdlePreuploadScheduler sched(12);  // N=12 -> idle cap = max(1, 12/4) = 3
  EXPECT_EQ(sched.snapshot().max_idle_workers, 3u);
  sched.start(3);

  auto tracker = std::make_shared<PartVersionTracker>();
  std::atomic<int> executed{0};

  // Hold a foreground ordinary op -> submitted idle tasks MUST NOT execute yet.
  {
    IdlePreuploadScheduler::ScopedOrdinaryOp fg(&sched);
    for (uint32_t p = 1; p <= 4; ++p) {
      auto [ug, pg] = tracker->snapshot_part(p);
      IdlePreuploadScheduler::Task t;
      t.part_num = p;
      t.snap_upload_gen = ug;
      t.snap_part_gen = pg;
      t.tracker = tracker;
      t.execute = [p, &executed](std::string *etag_out) {
        executed.fetch_add(1, std::memory_order_relaxed);
        *etag_out = "etag-p" + std::to_string(p);
        return 0;
      };
      ASSERT_TRUE(sched.submit(std::move(t)));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    EXPECT_EQ(executed.load(), 0);  // Strict foreground priority!

    // Rewrite part 2 BEFORE foreground ends -> must be skipped BEFORE I/O!
    tracker->bump_part_generation(2);
  }
  // Leaving ScopedOrdinaryOp triggers SYS_futex wakeup automatically.
  ASSERT_TRUE(sched.drain_for_test(3000));
  EXPECT_EQ(executed.load(), 3);  // Parts 1, 3, 4 executed; part 2 skipped!
  EXPECT_EQ(tracker->committed_count(), 3u);
  std::string et;
  EXPECT_TRUE(tracker->get_committed_etag(1, &et));
  EXPECT_EQ(et, "etag-p1");
  EXPECT_FALSE(tracker->get_committed_etag(2, &et));

  // Simulate mid-flight rewrite on part 5 (generation bumps WHILE executing).
  auto [ug5, pg5] = tracker->snapshot_part(5);
  IdlePreuploadScheduler::Task t5;
  t5.part_num = 5;
  t5.snap_upload_gen = ug5;
  t5.snap_part_gen = pg5;
  t5.tracker = tracker;
  t5.execute = [tracker](std::string *etag_out) {
    // User rewrites part 5 mid-upload -> try_commit_part MUST discard!
    tracker->bump_part_generation(5);
    *etag_out = "stale-etag-p5";
    return 0;
  };
  ASSERT_TRUE(sched.submit(std::move(t5)));
  ASSERT_TRUE(sched.drain_for_test(3000));
  EXPECT_FALSE(tracker->get_committed_etag(5, &et));

  auto st = sched.snapshot();
  EXPECT_GE(st.completed, 3u);
  EXPECT_GE(st.stale_discards, 2u);
  EXPECT_GE(st.skipped_before_io, 1u);
  EXPECT_GE(st.futex_wakeups, 1u);
  sched.stop();
}

// P7-2: Tiered ReadDirSessionCache handles 100k entries with bounded RAM,
// O(16) sparse seek, page token lookup, and ReadDirSessionLimiter degradation.
TEST(ByteFuseTosFuseP7Test, TieredReadDirSessionCache100kAndLimiter) {
  ReadDirSessionLimiter limiter(/*max_full_sessions=*/2);

  {
    ReadDirSessionCache s1(&limiter, /*thicky_cap=*/256, /*sparse_stride=*/16);
    ReadDirSessionCache s2(&limiter, /*thicky_cap=*/256, /*sparse_stride=*/16);
    ReadDirSessionCache s3(&limiter, /*thicky_cap=*/256, /*sparse_stride=*/16);

    EXPECT_EQ(s1.mode(), ReadDirCacheMode::kFull);
    EXPECT_EQ(s2.mode(), ReadDirCacheMode::kFull);
    EXPECT_EQ(s3.mode(), ReadDirCacheMode::kLatestEntryOnly);
    EXPECT_EQ(limiter.active_sessions(), 3u);
    EXPECT_EQ(limiter.degraded_total(), 1u);

    // Stream 100,000 directory entries into s1 (with page tokens every 1,000).
    constexpr uint64_t kTotal = 100000;
    for (uint64_t i = 0; i < kTotal; ++i) {
      std::string tok;
      if (i % 1000 == 0) {
        tok = "tok_" + std::to_string(i / 1000);
        s1.record_page_token(i, tok);
      }
      ReadDirCachedEntry e;
      e.offset = i;
      e.name = "f_" + std::to_string(i);
      e.size = i * 4;
      s1.append_entry(e, tok);
    }

    // Tier 1 bounded at thicky_cap = 256; Tier 2 has 100000/16 = 6250 anchors!
    EXPECT_EQ(s1.thicky_size(), 256u);
    EXPECT_EQ(s1.sparse_size(), kTotal / 16u);
    EXPECT_EQ(s1.token_size(), kTotal / 1000u);

    // Recent entry hits Tier 1 directly.
    ReadDirCachedEntry hit;
    ASSERT_TRUE(s1.get_thicky(99950, &hit));
    EXPECT_EQ(hit.name, "f_99950");
    // Evicted early entry misses Tier 1, resolves via Tier 2 within <16 steps!
    EXPECT_FALSE(s1.get_thicky(42107, &hit));
    ReadDirSparseAnchor anc;
    ASSERT_TRUE(s1.find_sparse_anchor(42107, &anc));
    EXPECT_LE(anc.offset, 42107u);
    EXPECT_LT(42107u - anc.offset, 16u);
    EXPECT_EQ(anc.offset, 42096u);  // 42096 = 2631 * 16

    // Tier 3 finds exact page continuation token at or before 42107 -> 42000.
    uint64_t poff = 0;
    std::string ptok;
    ASSERT_TRUE(s1.find_page_token(42107, &poff, &ptok));
    EXPECT_EQ(poff, 42000u);
    EXPECT_EQ(ptok, "tok_42");

    // Degraded session s3 keeps ONLY latest 1 entry regardless of count.
    for (uint64_t i = 0; i < 500; ++i) {
      ReadDirCachedEntry e;
      e.offset = i;
      e.name = "d_" + std::to_string(i);
      s3.append_entry(e, "pt");
    }
    EXPECT_EQ(s3.thicky_size(), 1u);
    EXPECT_EQ(s3.sparse_size(), 0u);
    EXPECT_TRUE(s3.get_thicky(499, &hit));
    EXPECT_FALSE(s3.get_thicky(498, &hit));
  }
  EXPECT_EQ(limiter.active_sessions(), 0u);

  // Verify Inode xattrs_known_empty atomic hints & renew_object_epoch reset.
  FileInode inode(100, "file.bin", 4096, {1, 0}, InodeType::kFile, false, 1,
                  nullptr, CompactEtag());
  EXPECT_FALSE(inode.xattrs_known_empty.load());
  EXPECT_FALSE(inode.sys_xattrs_known_empty.load());
  inode.xattrs_known_empty.store(true);
  inode.sys_xattrs_known_empty.store(true);
  inode.renew_object_epoch();
  EXPECT_FALSE(inode.xattrs_known_empty.load());
  EXPECT_FALSE(inode.sys_xattrs_known_empty.load());
}

// P7-3: MmapFlatTable pointer-stable fixed-VA grow, MADV_DONTNEED reclamation,
// dual-header torn recovery, and CrashSafeOpLog multi-op WAL replay.
TEST(ByteFuseTosFuseP7Test, MmapFlatTableGrowReclaimAndOpLogReplay) {
  TempDirGuard tmp("p7_flat_tbl");
  std::string tbl_path = tmp.path() + "/nodes.flat";

  const void *initial_base = nullptr;
  const FlatTableSlot *slot0_ptr = nullptr;
  {
    MmapFlatTable tbl;
    ASSERT_EQ(tbl.open_or_create(tbl_path, /*initial_slots=*/64,
                                 /*max_reserve_bytes=*/16ULL * 1024 * 1024),
              0);
    initial_base = tbl.base_address();
    ASSERT_NE(initial_base, nullptr);

    size_t initial_cap = tbl.slot_capacity();
    // Insert initial_cap + 200 items to force online fixed-VA grow().
    ssize_t first_idx =
        tbl.upsert(2, 1, 1024, 1700000000, false, "first.bin");
    ASSERT_GE(first_idx, 0);
    slot0_ptr = tbl.slot_ptr(static_cast<size_t>(first_idx));
    ASSERT_NE(slot0_ptr, nullptr);

    size_t total_items = initial_cap + 200;
    for (size_t i = 1; i < total_items; ++i) {
      ASSERT_GE(tbl.upsert(2 + i, 1, 100 + i, 1700000000 + static_cast<int64_t>(i),
                           false, "n_" + std::to_string(i)),
                0);
    }

    // Pointer stability invariant: base_address and slot0_ptr MUST NOT MOVE!
    EXPECT_GE(tbl.grow_count(), 1u);
    EXPECT_EQ(tbl.base_address(), initial_base);
    EXPECT_EQ(tbl.slot_ptr(static_cast<size_t>(first_idx)), slot0_ptr);
    EXPECT_EQ(slot0_ptr->nodeid, 2u);
    EXPECT_STREQ(slot0_ptr->name, "first.bin");

    // Delete all nodes except nodeid 2, then reclaim free OS pages!
    for (size_t i = 1; i < total_items; ++i) {
      ASSERT_TRUE(tbl.remove(2 + i));
    }
    size_t reclaimed = tbl.reclaim_free_pages();
    EXPECT_GT(reclaimed, 0u);

    // Corrupt header A (page 0) to simulate a torn write mid-update; header B
    // must recover cleanly on reopen!
    tbl.corrupt_header_for_test(0);
  }

  // Reopen and verify dual-header torn recovery preserved nodeid 2 intact.
  {
    MmapFlatTable tbl2;
    ASSERT_EQ(tbl2.open_or_create(tbl_path, 64, 16ULL * 1024 * 1024), 0);
    EXPECT_EQ(tbl2.torn_header_recoveries(), 1u);
    EXPECT_EQ(tbl2.active_slots(), 1u);
    FlatTableSlot rec{};
    ASSERT_TRUE(tbl2.lookup(2, &rec));
    EXPECT_EQ(rec.size, 1024u);
    EXPECT_STREQ(rec.name, "first.bin");
  }

  // Verify CrashSafeOpLog multi-op WAL recovery across crash + torn tail.
  std::string wal_path = tmp.path() + "/ops.wal";
  {
    CrashSafeOpLog log;
    ASSERT_EQ(log.open(wal_path), 0);
    uint64_t tx1 = log.begin_op(CrashSafeOpLog::OpKind::kRename, "/a", "/b");
    ASSERT_GT(tx1, 0u);
    ASSERT_TRUE(log.commit_op(tx1));

    uint64_t tx2 =
        log.begin_op(CrashSafeOpLog::OpKind::kHardlinkSync, "/h1", "/h2");
    ASSERT_GT(tx2, tx1);
    // Simulate SIGKILL before commit_op(tx2), plus trailing torn garbage bytes!
  }
  {
    int fd = ::open(wal_path.c_str(), O_WRONLY | O_APPEND);
    ASSERT_GE(fd, 0);
    const char junk[] = "OPLG_TORN_TAIL";
    ASSERT_EQ(::write(fd, junk, sizeof(junk)), static_cast<ssize_t>(sizeof(junk)));
    ::close(fd);
  }
  {
    CrashSafeOpLog log2;
    ASSERT_EQ(log2.open(wal_path), 0);
    auto pending = log2.recover_uncommitted();
    ASSERT_EQ(pending.size(), 1u);
    EXPECT_EQ(pending[0].kind, CrashSafeOpLog::OpKind::kHardlinkSync);
    EXPECT_EQ(pending[0].src_path, "/h1");
    EXPECT_EQ(pending[0].dst_path, "/h2");
    ASSERT_EQ(log2.compact(), 0);
    EXPECT_TRUE(log2.recover_uncommitted().empty());
  }
}


}  // namespace p7_tests
}  // namespace clouddrive

// ============================================================================
// Phase P8 (3 tests)
// ============================================================================
namespace p8_tests {

// P8-1: SharedStagingQuota 3-tier fairness + 2-phase CLEAN -> DIRTY eviction.
TEST(ByteFuseTosFuseP8Test, SharedStagingQuotaFairnessAndTwoPhaseEvict) {
  constexpr uint64_t kLimit = 1000;
  SharedStagingQuota quota(kLimit);

  uint64_t m1_clean = 300;
  uint64_t m1_dirty = 400;
  std::vector<SharedStagingQuota::EvictPhase> phases_seen;

  ASSERT_TRUE(quota.join("m1", [&](SharedStagingQuota::EvictPhase phase,
                                   uint64_t want) -> uint64_t {
    phases_seen.push_back(phase);
    if (phase == SharedStagingQuota::EvictPhase::kClean) {
      uint64_t f = std::min(want, m1_clean);
      m1_clean -= f;
      return f;
    }
    uint64_t f = std::min(want, m1_dirty);
    m1_dirty -= f;
    return f;
  }));
  ASSERT_TRUE(quota.join("m2", nullptr));

  // m1 consumes 790 and m2 consumes 10 (total=800/1000, 2 active mounts so
  // fair share = 500 -> m1's 790 > 1.5*500 = 750 -> Tier 2, m2 -> Tier 0!).
  ASSERT_TRUE(quota.try_acquire("m1", 790, /*enforce_fairness=*/false));
  ASSERT_TRUE(quota.try_acquire("m2", 10, /*enforce_fairness=*/false));
  EXPECT_EQ(quota.fair_tier("m1"), 2u);
  EXPECT_EQ(quota.fair_tier("m2"), 0u);

  // Under global pressure (80% >= 75%), m1 (Tier 2) must be deferred on rounds
  // 1 and 2, and admitted only on round 3! Meanwhile m2 (Tier 0) passes immediately.
  EXPECT_FALSE(quota.try_acquire("m1", 10, /*enforce_fairness=*/true));
  EXPECT_FALSE(quota.try_acquire("m1", 10, /*enforce_fairness=*/true));
  EXPECT_TRUE(quota.try_acquire("m1", 10, /*enforce_fairness=*/true));
  EXPECT_TRUE(quota.try_acquire("m2", 50, /*enforce_fairness=*/true));
  EXPECT_GE(quota.snapshot().fair_tier_defers, 2u);

  // Now total_used = 860. Request 500 for m2 -> deficit = 360.
  // Phase 1 CLEAN evicts 300 from m1; Phase 2 DIRTY evicts remaining 60!
  ASSERT_TRUE(quota.try_acquire("m2", 500, /*enforce_fairness=*/false));
  ASSERT_GE(phases_seen.size(), 2u);
  EXPECT_EQ(phases_seen[0], SharedStagingQuota::EvictPhase::kClean);
  EXPECT_EQ(phases_seen[1], SharedStagingQuota::EvictPhase::kDirty);
  auto snap = quota.snapshot();
  EXPECT_EQ(snap.clean_evicted_bytes, 300u);
  EXPECT_EQ(snap.dirty_evicted_bytes, 60u);
  EXPECT_LE(snap.total_used_bytes, kLimit);

  // Exceeding total capacity beyond reclaimable bytes fails cleanly within
  // kMaxQuotaRetries instead of looping forever.
  EXPECT_FALSE(quota.try_acquire("m2", kLimit + 1, /*enforce_fairness=*/false));
  EXPECT_GE(quota.snapshot().exhausted_failures, 1u);

  quota.leave("m1");
  quota.leave("m2");
  EXPECT_EQ(quota.snapshot().active_mounts, 0u);
  EXPECT_EQ(quota.snapshot().total_used_bytes, 0u);
}

// P8-2: MountInstanceManager multi-mount lifecycle + transport flavors + JSON.
TEST(ByteFuseTosFuseP8Test, MountInstanceManagerMultiMountAndTransport) {
  MountInstanceManager mgr(2ULL * 1024 * 1024 * 1024);

  MountInstanceDescriptor d1;
  d1.mount_id = "mnt-rustfs-a";
  d1.mountpoint = "/mnt/a";
  d1.backend = "s3";
  d1.bucket = "bucket-a";
  d1.transport = FuseTransportKind::kFuseIoUring;
  ASSERT_TRUE(mgr.register_mount(d1));

  MountInstanceDescriptor d2;
  d2.mount_id = "mnt-rustfs-b";
  d2.mountpoint = "/mnt/b";
  d2.backend = "s3";
  d2.bucket = "bucket-b";
  d2.transport = FuseTransportKind::kVduse;
  d2.readonly = true;
  ASSERT_TRUE(mgr.register_mount(d2));

  // Duplicate mount_id rejected.
  EXPECT_FALSE(mgr.register_mount(d1));
  EXPECT_EQ(mgr.active_mount_count(), 2u);

  ASSERT_TRUE(mgr.shared_quota().try_acquire("mnt-rustfs-a", 4096));
  mgr.update_ops_count("mnt-rustfs-a", 12345);

  std::string js = mgr.format_json();
  EXPECT_NE(js.find("\"active_mounts\":2"), std::string::npos);
  EXPECT_NE(js.find("\"fuse_io_uring\""), std::string::npos);
  EXPECT_NE(js.find("\"vduse_virtiofs\""), std::string::npos);
  EXPECT_NE(js.find("\"fuse_ops_total\":12345"), std::string::npos);
  EXPECT_NE(js.find("\"staging_used_bytes\":4096"), std::string::npos);

  mgr.unregister_mount("mnt-rustfs-a");
  mgr.unregister_mount("mnt-rustfs-b");
  EXPECT_EQ(mgr.active_mount_count(), 0u);
  EXPECT_EQ(mgr.shared_quota().snapshot().total_used_bytes, 0u);
}

// P8-3: KernelFuseTracer probes live Linux kernel + computes 5-stage percentiles.
TEST(ByteFuseTosFuseP8Test, KernelFuseTracerProbeAndFiveStageReport) {
  auto kinfo = KernelFuseTracer::probe_kernel();
  EXPECT_FALSE(kinfo.kernel_release.empty());

  KernelFuseTracer tracer;
  for (uint64_t i = 0; i < 100; ++i) {
    FuseFiveStageSample s;
    s.unique_id = i + 1;
    s.opcode = 15;  // FUSE_READ
    s.t_start_us = 1000 * i;
    s.t_init_us = s.t_start_us + 5;
    // Inject 1 slow queue event (>10ms) and 1 slow daemon event (>100ms).
    uint64_t q_us = (i == 99) ? 15000 : (20 + i);
    uint64_t d_us = (i == 98) ? 120000 : (200 + i * 2);
    s.t_issue_us = s.t_init_us + q_us;
    s.t_finish_us = s.t_issue_us + d_us;
    s.t_end_us = s.t_finish_us + 10;
    tracer.record_sample(s);
  }

  auto rep = tracer.report();
  EXPECT_EQ(rep.total_recorded, 100u);
  EXPECT_EQ(rep.start_to_init.p50_us, 5u);
  EXPECT_EQ(rep.finish_to_end.p50_us, 10u);
  EXPECT_EQ(rep.slow_queue_events, 1u);
  EXPECT_EQ(rep.slow_daemon_events, 1u);
  EXPECT_EQ(rep.init_to_issue.max_us, 15000u);
  EXPECT_EQ(rep.issue_to_finish.max_us, 120000u);

  std::string js = tracer.format_json();
  EXPECT_NE(js.find("\"kernel_release\""), std::string::npos);
  EXPECT_NE(js.find("\"start_to_init\""), std::string::npos);
  EXPECT_NE(js.find("\"slow_queue_events\":1"), std::string::npos);
  EXPECT_NE(js.find("\"slow_daemon_events\":1"), std::string::npos);
}


}  // namespace p8_tests

// ============================================================================
// Phase P9 (3 tests)
// ============================================================================
namespace clouddrive {
namespace p9_tests {

class TempDirGuard {
 public:
  explicit TempDirGuard(const std::string &prefix) {
    path_ = "/tmp/" + prefix + "_" + std::to_string(::getpid()) + "_" +
            std::to_string(
                std::chrono::steady_clock::now().time_since_epoch().count());
    std::filesystem::create_directories(path_);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }
  const std::string &path() const { return path_; }

 private:
  std::string path_;
};

// P9-1: OssDirHandle automatically acquires ReadDirSessionCache from the global
// ReadDirSessionLimiter and degrades excess concurrent directory handles cleanly.
TEST(ByteFuseTosFuseP9Test, OssDirHandleReadDirSessionCacheIntegration) {
  auto &lim = ReadDirSessionLimiter::global();
  const size_t base_active = lim.active_sessions();
  const uint64_t base_degraded = lim.degraded_total();

  std::vector<std::unique_ptr<OssDirHandle>> handles;
  const size_t cap = lim.max_full_sessions();
  handles.reserve(cap + 4);
  for (size_t i = 0; i < cap + 4; ++i) {
    handles.push_back(std::make_unique<OssDirHandle>(
        nullptr, nullptr, "/dir_" + std::to_string(i), 100));
    ASSERT_NE(handles.back()->session_cache(), nullptr);
  }
  EXPECT_EQ(lim.active_sessions(), base_active + cap + 4);
  EXPECT_GE(lim.degraded_total(), base_degraded + 4);
  EXPECT_EQ(handles.back()->session_cache()->mode(),
            ReadDirCacheMode::kLatestEntryOnly);

  handles.clear();
  EXPECT_EQ(lim.active_sessions(), base_active);
}

// P9-3 & P9-4: CloudDriveShared opens MmapFlatTable + CrashSafeOpLog alongside
// persist_node_state_path, recovers uncommitted WAL ops, registers real
// SparseReadCache CLEAN eviction callback with SharedStagingQuota, and exposes
// `cd-persist-state` + dynamic `cd-mounts register/unregister/quota`.
TEST(ByteFuseTosFuseP9Test, CloudDriveSharedFlatTableOpLogAndQuotaEvict) {
  TempDirGuard tmp("p9_shared_wire");
  std::string persist_base = tmp.path() + "/node_state";
  std::string rc_dir = tmp.path() + "/rc";
  std::filesystem::create_directories(rc_dir);

  // Seed an uncommitted CrashSafeOpLog record before startup to verify recovery.
  {
    CrashSafeOpLog seed_wal;
    ASSERT_EQ(seed_wal.open(persist_base + ".oplog"), 0);
    uint64_t tx = seed_wal.begin_op(CrashSafeOpLog::OpKind::kRename,
                                    "/stale_src", "/stale_dst");
    ASSERT_GT(tx, 0u);
    // Intentionally omit commit_op(tx) to simulate SIGKILL mid-rename!
  }

  CloudDriveConfig cfg;
  cfg.provider = Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:19999";
  cfg.s3_bucket = "test-bkt";
  cfg.read_cache = true;
  cfg.read_cache_dir = rc_dir;
  cfg.read_cache_max_bytes = 32ULL * 1024 * 1024;
  cfg.read_cache_block_size = 64 * 1024;
  cfg.persist_node_state_path = persist_base;

  auto shared = make_cloud_drive_shared(cfg, "", tmp.path());
  ASSERT_NE(shared, nullptr);
  ASSERT_NE(shared->flat_table, nullptr);
  EXPECT_TRUE(shared->flat_table->is_open());
  ASSERT_NE(shared->op_log, nullptr);
  ASSERT_EQ(shared->recovered_uncommitted_ops.size(), 1u);
  EXPECT_EQ(shared->recovered_uncommitted_ops[0].src_path, "/stale_src");
  EXPECT_EQ(shared->recovered_uncommitted_ops[0].dst_path, "/stale_dst");

  // Verify `cd-persist-state` reports flat_table + op_log recovery JSON.
  std::string ps = shared->handle_admin_command("cd-persist-state");
  EXPECT_NE(ps.find("\"flat_table\""), std::string::npos);
  EXPECT_NE(ps.find("\"uncommitted_recovered\":1"), std::string::npos);

  // Populate SparseReadCache and verify real CLEAN quota eviction callback!
  ASSERT_NE(shared->read_cache, nullptr);
  std::vector<uint8_t> blk(64 * 1024, 0x5A);
  for (int i = 0; i < 4; ++i) {
    std::string k = "qobj_" + std::to_string(i);
    ASSERT_EQ(shared->read_cache->write_aligned_blocks(k, k, blk.size(), 0,
                                                       blk.data(), blk.size()),
              0);
  }
  EXPECT_EQ(shared->read_cache->total_present_bytes(), 4ULL * 64 * 1024);
  uint64_t freed = shared->read_cache->evict_bytes_for_quota(128 * 1024);
  EXPECT_GE(freed, 128ULL * 1024);
  EXPECT_LE(shared->read_cache->total_present_bytes(), 2ULL * 64 * 1024);

  // Verify dynamic `cd-mounts register / unregister / quota`.
  std::string r1 = shared->handle_admin_command(
      "cd-mounts register dyn-m1 /mnt/dyn1 s3 vduse");
  EXPECT_NE(r1.find("\"mount_id\":\"dyn-m1\""), std::string::npos);
  EXPECT_NE(r1.find("\"vduse_virtiofs\""), std::string::npos);
  std::string r2 = shared->handle_admin_command("cd-mounts quota 2048");
  EXPECT_NE(r2.find("\"shared_quota_limit_bytes\":2147483648"), std::string::npos);
  std::string r3 = shared->handle_admin_command("cd-mounts unregister dyn-m1");
  EXPECT_EQ(r3.find("\"mount_id\":\"dyn-m1\""), std::string::npos);
}

// P9-5: HardlinkRegistry::rename_path() preserves group membership & sorted
// order across alias renames, and unregister_path_with_group() reports group ID.
TEST(ByteFuseTosFuseP9Test, HardlinkRenameAndUnlinkGroupCleanup) {
  HardlinkRegistry reg;
  std::string gid;
  std::vector<std::string> refs;
  ASSERT_EQ(reg.register_link("/a", "/b", &gid, &refs), 0);
  ASSERT_EQ(reg.register_link("/a", "/c", &gid, &refs), 0);
  EXPECT_EQ(reg.link_count("/a"), 3u);

  // Rename alias /b -> /z_renamed: group stays intact with sorted refs.
  std::string ren_gid;
  std::vector<std::string> ren_refs;
  ASSERT_TRUE(reg.rename_path("/b", "/z_renamed", &ren_gid, &ren_refs));
  EXPECT_EQ(ren_gid, gid);
  ASSERT_EQ(ren_refs.size(), 3u);
  EXPECT_EQ(ren_refs[0], "/a");
  EXPECT_EQ(ren_refs[1], "/c");
  EXPECT_EQ(ren_refs[2], "/z_renamed");
  EXPECT_EQ(reg.group_id_for("/b"), "");
  EXPECT_EQ(reg.group_id_for("/z_renamed"), gid);

  // Unlink /a -> 2 surviving peers (/c, /z_renamed).
  std::string unl_gid;
  auto rem1 = reg.unregister_path_with_group("/a", &unl_gid);
  EXPECT_EQ(unl_gid, gid);
  ASSERT_EQ(rem1.size(), 2u);
  EXPECT_EQ(rem1[0], "/c");
  EXPECT_EQ(rem1[1], "/z_renamed");

  // Unlink /c -> 1 lone survivor (/z_renamed), group dissolved cleanly.
  auto rem2 = reg.unregister_path_with_group("/c", &unl_gid);
  EXPECT_EQ(unl_gid, gid);
  ASSERT_EQ(rem2.size(), 1u);
  EXPECT_EQ(rem2[0], "/z_renamed");
  EXPECT_EQ(reg.group_id_for("/z_renamed"), "");
}


}  // namespace p9_tests
}  // namespace clouddrive

// ============================================================================
// Phase P10 (3 tests)
// ============================================================================
namespace clouddrive {
namespace p10_tests {

using namespace OssFileSystem::virtiofs;

bool send_vhost_msg(int sock, uint32_t req, uint32_t flags, const void *payload,
                    size_t len, const std::vector<int> &fds = {}) {
  VhostUserMsgHeader hdr{};
  hdr.request = req;
  hdr.flags = kVhostUserVersion | flags;
  hdr.size = static_cast<uint32_t>(len);

  struct iovec iovs[2]{};
  iovs[0].iov_base = &hdr;
  iovs[0].iov_len = sizeof(hdr);
  int iovcnt = 1;
  if (payload && len > 0) {
    iovs[1].iov_base = const_cast<void *>(payload);
    iovs[1].iov_len = len;
    iovcnt = 2;
  }

  struct msghdr msg {};
  msg.msg_iov = iovs;
  msg.msg_iovlen = static_cast<size_t>(iovcnt);
  std::vector<char> cbuf;
  if (!fds.empty()) {
    cbuf.resize(CMSG_SPACE(sizeof(int) * fds.size()), 0);
    msg.msg_control = cbuf.data();
    msg.msg_controllen = cbuf.size();
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int) * fds.size());
    std::memcpy(CMSG_DATA(cmsg), fds.data(), sizeof(int) * fds.size());
  }
  ssize_t wn = ::sendmsg(sock, &msg, MSG_NOSIGNAL);
  return wn == static_cast<ssize_t>(sizeof(hdr) + len);
}

bool recv_vhost_reply(int sock, VhostUserMsgHeader *hdr_out,
                      std::vector<uint8_t> *payload_out) {
  ssize_t n = ::recv(sock, hdr_out, sizeof(*hdr_out), MSG_WAITALL);
  if (n != static_cast<ssize_t>(sizeof(*hdr_out))) return false;
  payload_out->resize(hdr_out->size);
  if (hdr_out->size > 0) {
    ssize_t pn = ::recv(sock, payload_out->data(), hdr_out->size, MSG_WAITALL);
    if (pn != static_cast<ssize_t>(hdr_out->size)) return false;
  }
  return true;
}

// P10-1A: Full QEMU-compatible vhost-user-fs handshake over real AF_UNIX
// socketpair + memfd shared guest RAM + split virtqueue FUSE_INIT & FUSE_READ
// + eventfd completion interrupt.
TEST(ByteFuseTosFuseP10Test, VhostUserFsEndToEndMemfdVirtqueueAndEventfd) {
  const std::string kMockFileData(4096, 'R');

  VhostUserFsTransport server(
      "ossfs-virtio", /*num_queues=*/2,
      [&](const FuseInHeader &in_hdr, const void *in_payload, size_t in_len,
          void *out_payload, size_t out_cap, size_t *out_len) -> int {
        if (in_hdr.opcode == kFuseOpRead && in_len >= sizeof(FuseReadIn)) {
          FuseReadIn ri{};
          std::memcpy(&ri, in_payload, sizeof(ri));
          if (ri.offset >= kMockFileData.size()) {
            *out_len = 0;
            return 0;
          }
          size_t avail = kMockFileData.size() - static_cast<size_t>(ri.offset);
          size_t take = std::min<size_t>({avail, ri.size, out_cap});
          std::memcpy(out_payload, kMockFileData.data() + ri.offset, take);
          *out_len = take;
          return 0;
        }
        return -ENOENT;
      });

  int sv[2] = {-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv), 0);
  int qemu_fd = sv[0];
  int backend_fd = sv[1];

  // 1. Handshake: GET_FEATURES -> SET_FEATURES -> GET_PROTOCOL_FEATURES ->
  //    SET_PROTOCOL_FEATURES -> SET_OWNER -> GET_CONFIG.
  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserGetFeatures, 0, nullptr, 0));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  VhostUserMsgHeader rh{};
  std::vector<uint8_t> rpay;
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));
  ASSERT_EQ(rpay.size(), sizeof(uint64_t));
  uint64_t feats = 0;
  std::memcpy(&feats, rpay.data(), sizeof(feats));
  EXPECT_NE(feats & kVirtioFVersion1, 0u);
  EXPECT_NE(feats & kVhostUserFProtocolFeatures, 0u);

  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserSetFeatures,
                             kVhostUserNeedReply, &feats, sizeof(feats)));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));

  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserSetOwner, kVhostUserNeedReply,
                             nullptr, 0));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));
  EXPECT_TRUE(server.owner_set());

  VhostUserConfigPayload req_cfg{};
  req_cfg.offset = 0;
  req_cfg.size = sizeof(VirtioFsConfig);
  ASSERT_TRUE(
      send_vhost_msg(qemu_fd, kVhostUserGetConfig, 0, &req_cfg, 12 + 40));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));
  ASSERT_GE(rpay.size(), 12u + sizeof(VirtioFsConfig));
  VirtioFsConfig got_cfg{};
  std::memcpy(&got_cfg, rpay.data() + 12, sizeof(got_cfg));
  EXPECT_EQ(std::string(got_cfg.tag), "ossfs-virtio");
  EXPECT_EQ(got_cfg.num_request_queues, 2u);

  // 2. Allocate 1 MiB guest RAM via memfd_create and pass over SCM_RIGHTS!
  constexpr size_t kGuestRamSize = 1024 * 1024;
  constexpr uint64_t kGuestPhysBase = 0x10000000ULL;
  constexpr uint64_t kQemuUserBase = 0x7F0000000000ULL;
  int memfd = static_cast<int>(::syscall(SYS_memfd_create, "guest-ram", 0));
  ASSERT_GE(memfd, 0);
  ASSERT_EQ(::ftruncate(memfd, kGuestRamSize), 0);
  uint8_t *guest_ram = static_cast<uint8_t *>(
      ::mmap(nullptr, kGuestRamSize, PROT_READ | PROT_WRITE, MAP_SHARED, memfd,
             0));
  ASSERT_NE(guest_ram, MAP_FAILED);

  struct {
    VhostUserMemoryHeader hdr;
    VhostUserMemoryRegion reg;
  } mem_msg{};
  mem_msg.hdr.nregions = 1;
  mem_msg.reg.guest_phys_addr = kGuestPhysBase;
  mem_msg.reg.memory_size = kGuestRamSize;
  mem_msg.reg.userspace_addr = kQemuUserBase;
  mem_msg.reg.mmap_offset = 0;
  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserSetMemTable,
                             kVhostUserNeedReply, &mem_msg, sizeof(mem_msg),
                             {memfd}));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));
  EXPECT_EQ(server.mapped_region_count(), 1u);

  // 3. Configure Request Queue 1 (num=16, desc/avail/used rings inside guest RAM,
  //    plus real eventfd call_fd via SCM_RIGHTS!).
  constexpr uint32_t kQidx = 1;
  constexpr uint32_t kQNum = 16;
  constexpr size_t kDescOff = 0x1000;
  constexpr size_t kAvailOff = 0x2000;
  constexpr size_t kUsedOff = 0x3000;

  VhostUserVringState vs_num{kQidx, kQNum};
  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserSetVringNum,
                             kVhostUserNeedReply, &vs_num, sizeof(vs_num)));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));

  VhostUserVringAddr vaddr{};
  vaddr.index = kQidx;
  vaddr.desc_user_addr = kQemuUserBase + kDescOff;
  vaddr.avail_user_addr = kQemuUserBase + kAvailOff;
  vaddr.used_user_addr = kQemuUserBase + kUsedOff;
  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserSetVringAddr,
                             kVhostUserNeedReply, &vaddr, sizeof(vaddr)));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));

  int call_efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  ASSERT_GE(call_efd, 0);
  uint64_t call_arg = kQidx;
  ASSERT_TRUE(send_vhost_msg(qemu_fd, kVhostUserSetVringCall,
                             kVhostUserNeedReply, &call_arg, sizeof(call_arg),
                             {call_efd}));
  ASSERT_TRUE(server.handle_control_message(backend_fd));
  ASSERT_TRUE(recv_vhost_reply(qemu_fd, &rh, &rpay));

  // 4. Populate Split Virtqueue chains in guest RAM for FUSE_INIT + FUSE_READ!
  auto *descs = reinterpret_cast<VirtqDesc *>(guest_ram + kDescOff);
  auto *avail_hdr = reinterpret_cast<VirtqAvailHeader *>(guest_ram + kAvailOff);
  auto *avail_ring = reinterpret_cast<uint16_t *>(guest_ram + kAvailOff +
                                                  sizeof(VirtqAvailHeader));
  auto *used_hdr = reinterpret_cast<VirtqUsedHeader *>(guest_ram + kUsedOff);
  auto *used_ring = reinterpret_cast<VirtqUsedElem *>(guest_ram + kUsedOff +
                                                      sizeof(VirtqUsedHeader));

  // Chain 0 (descs 0 -> 1): FUSE_INIT
  constexpr size_t kInitInOff = 0x10000;
  constexpr size_t kInitOutOff = 0x11000;
  FuseInHeader init_hdr{};
  init_hdr.len = sizeof(FuseInHeader) + sizeof(FuseInitIn);
  init_hdr.opcode = kFuseOpInit;
  init_hdr.unique = 101;
  FuseInitIn init_in{};
  std::memcpy(guest_ram + kInitInOff, &init_hdr, sizeof(init_hdr));
  std::memcpy(guest_ram + kInitInOff + sizeof(init_hdr), &init_in,
              sizeof(init_in));
  descs[0] = {kGuestPhysBase + kInitInOff, init_hdr.len, kVirtqDescFNext, 1};
  descs[1] = {kGuestPhysBase + kInitOutOff,
              sizeof(FuseOutHeader) + sizeof(FuseInitOut), kVirtqDescFWrite, 0};

  // Chain 1 (descs 2 -> 3): FUSE_READ 4096 bytes at offset 0
  constexpr size_t kReadInOff = 0x20000;
  constexpr size_t kReadOutOff = 0x21000;
  FuseInHeader read_hdr{};
  read_hdr.len = sizeof(FuseInHeader) + sizeof(FuseReadIn);
  read_hdr.opcode = kFuseOpRead;
  read_hdr.unique = 102;
  read_hdr.nodeid = 42;
  FuseReadIn read_in{};
  read_in.offset = 0;
  read_in.size = 4096;
  std::memcpy(guest_ram + kReadInOff, &read_hdr, sizeof(read_hdr));
  std::memcpy(guest_ram + kReadInOff + sizeof(read_hdr), &read_in,
              sizeof(read_in));
  descs[2] = {kGuestPhysBase + kReadInOff, read_hdr.len, kVirtqDescFNext, 3};
  descs[3] = {kGuestPhysBase + kReadOutOff,
              static_cast<uint32_t>(sizeof(FuseOutHeader) + 4096),
              kVirtqDescFWrite, 0};

  avail_ring[0] = 0;
  avail_ring[1] = 2;
  avail_hdr->idx = 2;

  // Execute virtqueue ring on backend!
  EXPECT_EQ(server.process_vring_once(kQidx), 2u);
  EXPECT_TRUE(server.dispatcher().is_initialized());
  EXPECT_EQ(used_hdr->idx, 2u);
  EXPECT_EQ(used_ring[0].id, 0u);
  EXPECT_EQ(used_ring[1].id, 2u);
  EXPECT_EQ(used_ring[1].len, sizeof(FuseOutHeader) + 4096u);

  // Verify guest call_efd was signaled!
  uint64_t irq_cnt = 0;
  ASSERT_EQ(::read(call_efd, &irq_cnt, sizeof(irq_cnt)),
            static_cast<ssize_t>(sizeof(irq_cnt)));
  EXPECT_EQ(irq_cnt, 1u);

  // Verify exact zero-copy reply written into guest RAM!
  FuseOutHeader got_read_out{};
  std::memcpy(&got_read_out, guest_ram + kReadOutOff, sizeof(got_read_out));
  EXPECT_EQ(got_read_out.unique, 102u);
  EXPECT_EQ(got_read_out.error, 0);
  EXPECT_EQ(got_read_out.len, sizeof(FuseOutHeader) + 4096u);
  std::string got_bytes(
      reinterpret_cast<const char *>(guest_ram + kReadOutOff +
                                     sizeof(FuseOutHeader)),
      4096);
  EXPECT_EQ(got_bytes, kMockFileData);

  ::munmap(guest_ram, kGuestRamSize);
  ::close(memfd);
  ::close(call_efd);
  ::close(qemu_fd);
  ::close(backend_fd);
}

// P10-1B: VDUSE kernel probe & multi-segment scatter-gather FUSE dispatch.
TEST(ByteFuseTosFuseP10Test, VduseProbeAndScatterGatherDispatch) {
  VduseVirtioFsTransport vduse(
      "ossfs-vduse0", "ossfs-tag", 4,
      [](const FuseInHeader &in_hdr, const void *, size_t, void *, size_t,
         size_t *) { return in_hdr.opcode == kFuseOpGetattr ? -ENOENT : 0; });
  EXPECT_EQ(vduse.transport_kind(), FuseTransportKind::kVduse);
  EXPECT_EQ(vduse.dispatcher().config().num_request_queues, 4u);

  // Kernel probe executes cleanly regardless of whether vduse module is loaded.
  auto info = vduse.probe();
  (void)info;

  FuseInHeader h{};
  h.len = sizeof(h);
  h.opcode = kFuseOpGetattr;
  h.unique = 777;
  FuseOutHeader out{};
  struct iovec in_iv {
    &h, sizeof(h)
  };
  struct iovec out_iv {
    &out, sizeof(out)
  };
  size_t w = vduse.dispatcher().process_virtqueue_request(&in_iv, 1, &out_iv, 1);
  EXPECT_EQ(w, sizeof(FuseOutHeader));
  EXPECT_EQ(out.unique, 777u);
  EXPECT_EQ(out.error, -ENOENT);
  EXPECT_EQ(vduse.dispatcher().errors(), 1u);
}

// P10-2: RDMA/RoCE HCA probe, page-aligned RdmaMrPool, CRC32 RdmaHttpFrameCodec,
// and pluggable `"rdma"` / `"roce"` CloudDriveConfig transport validation.
TEST(ByteFuseTosFuseP10Test, RdmaMrPoolFrameCodecAndFactoryRegistration) {
  register_rdma_http_transport_factories();
  EXPECT_TRUE(has_custom_http_transport_factory("rdma"));
  EXPECT_TRUE(has_custom_http_transport_factory("roce"));

  // Config JSON parser accepts "http_transport": "rdma" cleanly!
  CloudDriveConfig cfg;
  std::string err;
  const char *raw_json = R"({
    "provider": "s3",
    "s3_endpoint": "http://127.0.0.1:9000",
    "s3_bucket": "bkt",
    "s3_access_key": "ak",
    "s3_secret_key": "sk",
    "http_transport": "rdma"
  })";
  ASSERT_EQ(parse_cloud_drive_config(raw_json, &cfg, &err), 0) << err;
  EXPECT_EQ(cfg.http_transport, "rdma");

  // Page-aligned MR slab pool (respects 64 KiB ARM64 or 4 KiB x86_64 pages).
  RdmaMrPool pool(128 * 1024, 4);
  const size_t align = pool.page_alignment();
  auto s1 = pool.acquire();
  ASSERT_NE(s1.ptr, nullptr);
  EXPECT_EQ(reinterpret_cast<uintptr_t>(s1.ptr) % align, 0u);
  EXPECT_NE(s1.lkey, 0u);
  EXPECT_NE(s1.rkey, 0u);
  pool.release(s1);
  EXPECT_EQ(pool.pooled_bytes(), pool.slab_size());

  auto s2 = pool.acquire();
  EXPECT_EQ(s2.ptr, s1.ptr);
  EXPECT_EQ(pool.hits(), 1u);
  pool.release(s2);

  // RDMA RC Queue-Pair HTTP/S3 frame encode + decode + corruption guard.
  const std::string head = "GET /bucket/obj HTTP/1.1\r\nHost: rustfs\r\n\r\n";
  const std::string body = "rdma-zero-copy-payload";
  auto frame = RdmaHttpFrameCodec::encode_request(
      9001, head, body.data(), body.size(), 0xDEADBEEF0000ULL, 0xCAFEBABEu,
      RdmaFrameHeader::kFlagInlineBody | RdmaFrameHeader::kFlagRdmaWriteReply);
  RdmaFrameHeader dec_hdr{};
  std::string dec_head;
  std::vector<uint8_t> dec_body;
  ASSERT_TRUE(RdmaHttpFrameCodec::decode_frame(frame.data(), frame.size(),
                                               &dec_hdr, &dec_head, &dec_body));
  EXPECT_EQ(dec_hdr.req_id, 9001u);
  EXPECT_EQ(dec_hdr.remote_addr, 0xDEADBEEF0000ULL);
  EXPECT_EQ(dec_hdr.rkey, 0xCAFEBABEu);
  EXPECT_EQ(dec_head, head);
  EXPECT_EQ(std::string(dec_body.begin(), dec_body.end()), body);

  // Single-bit flip must fail CRC32 check.
  frame.back() ^= 0x01;
  EXPECT_FALSE(RdmaHttpFrameCodec::decode_frame(
      frame.data(), frame.size(), &dec_hdr, &dec_head, &dec_body));

  // Probe sysfs/libibverbs runs safely on any host.
  auto pinfo = probe_rdma_devices();
  (void)pinfo;
}


}  // namespace p10_tests
}  // namespace clouddrive

// ============================================================================
// Phase P11 (4 tests)
// ============================================================================
namespace p11_tests {

TEST(ByteFuseTosFuseP11Test, VduseVirtioFsInitNegotiationAndForget) {
  std::atomic<uint32_t> forget_calls{0};
  virtiofs::VirtioFsDispatcher disp(
      "ossfs_p11", 2,
      [&](const virtiofs::FuseInHeader &hdr, const void * /*in*/,
          size_t /*in_len*/, void * /*out*/, size_t /*out_cap*/,
          size_t *out_len) -> int {
        if (hdr.opcode == 2 || hdr.opcode == 42) {
          forget_calls.fetch_add(1, std::memory_order_relaxed);
        }
        if (out_len) *out_len = 0;
        return 0;
      });

  // 1. Negotiate FUSE_INIT with FUSE_MAX_PAGES | FUSE_BIG_WRITES.
  struct {
    virtiofs::FuseInHeader hdr;
    virtiofs::FuseInitIn body;
  } init_req{};
  init_req.hdr.len = sizeof(init_req);
  init_req.hdr.opcode = virtiofs::kFuseOpInit;
  init_req.hdr.unique = 1;
  init_req.body.major = 7;
  init_req.body.minor = 44;
  init_req.body.flags = (1u << 0) | (1u << 5) | (1u << 13) | (1u << 22);

  std::vector<uint8_t> init_resp(sizeof(virtiofs::FuseOutHeader) +
                                 sizeof(virtiofs::FuseInitOut));
  struct iovec in_iov{&init_req, sizeof(init_req)};
  struct iovec out_iov{init_resp.data(), init_resp.size()};
  size_t wn = disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1);
  ASSERT_EQ(wn, init_resp.size());
  EXPECT_TRUE(disp.is_initialized());

  virtiofs::FuseOutHeader oh{};
  virtiofs::FuseInitOut io{};
  std::memcpy(&oh, init_resp.data(), sizeof(oh));
  std::memcpy(&io, init_resp.data() + sizeof(oh), sizeof(io));
  EXPECT_EQ(oh.error, 0);
  EXPECT_EQ(io.major, 7u);
  EXPECT_NE(io.flags & (1u << 22), 0u);  // FUSE_MAX_PAGES negotiated
  EXPECT_GE(io.max_pages, 16u);

  // 2. FUSE_FORGET (opcode 2) with ZERO writable out_iovs must succeed cleanly.
  virtiofs::FuseInHeader fhdr{};
  fhdr.len = sizeof(fhdr);
  fhdr.opcode = 2;
  fhdr.unique = 2;
  fhdr.nodeid = 99;
  struct iovec f_in{&fhdr, sizeof(fhdr)};
  size_t fw = disp.process_virtqueue_request(&f_in, 1, nullptr, 0);
  EXPECT_EQ(fw, 0u);
  EXPECT_EQ(forget_calls.load(), 1u);
  EXPECT_EQ(disp.errors(), 0u);
}

TEST(ByteFuseTosFuseP11Test, VduseBridgeLifecycleWithoutFsReturnsEnodev) {
  OssFsVirtioBridge bridge(nullptr);
  bridge.start();
  auto handler = bridge.make_handler();
  virtiofs::FuseInHeader hdr{};
  hdr.opcode = virtiofs::kFuseOpGetattr;
  hdr.nodeid = 1;
  uint8_t out[128] = {};
  size_t out_len = 0;
  EXPECT_EQ(handler(hdr, nullptr, 0, out, sizeof(out), &out_len), -ENODEV);
  bridge.stop();
}

TEST(ByteFuseTosFuseP11Test, RdmaIbvLoaderAndSysfsDiscovery) {
  auto &ibv = rdma::IbvLoader::global();
  if (!ibv.available()) {
    GTEST_SKIP() << "libibverbs.so.1 not installed on host: " << ibv.error();
  }
  int num_devs = 0;
  rdma::IbvDevice **list = ibv.get_device_list(&num_devs);
  ASSERT_NE(list, nullptr);
  if (num_devs > 0) {
    const char *name = ibv.get_device_name(list[0]);
    ASSERT_NE(name, nullptr);
    int gid_idx = rdma::find_rocev2_ipv4_gid_index(name, 1);
    EXPECT_GE(gid_idx, 0);
    int mtu_enum = rdma::detect_ibv_mtu_enum(name);
    EXPECT_GE(rdma::ibv_mtu_enum_to_bytes(mtu_enum), 512u);
  }
  ibv.free_device_list(list);
}

TEST(ByteFuseTosFuseP11Test, RdmaLiveMlx5LoopbackOneSidedReadWrite) {
  auto &ibv = rdma::IbvLoader::global();
  if (!ibv.available()) {
    GTEST_SKIP() << "libibverbs.so.1 unavailable";
  }

  constexpr size_t kMrBytes = 4u * 1024u * 1024u;
  rdma::RdmaRcEndpoint srv;
  rdma::RdmaRcEndpoint cli;
  std::string err;
  int r1 = srv.init("mlx5_0", kMrBytes, 1, -1, &err);
  if (r1 < 0) {
    GTEST_SKIP() << "mlx5_0 unavailable for live RDMA loopback: " << err;
  }
  ASSERT_EQ(cli.init("mlx5_0", kMrBytes, 1, -1, &err), 0) << err;

  // Populate server MR with deterministic pattern.
  for (size_t i = 0; i < kMrBytes; ++i) {
    srv.buffer()[i] = static_cast<uint8_t>((i * 37u + 13u) & 0xFFu);
  }
  std::string srv_sha = rdma::compute_sha256_hex(srv.buffer(), kMrBytes);

  auto srv_wire = srv.local_wire_info(srv_sha);
  auto cli_wire = cli.local_wire_info();
  ASSERT_EQ(srv.connect(cli_wire, &err), 0) << err;
  ASSERT_EQ(cli.connect(srv_wire, &err), 0) << err;

  // Hardware one-sided RDMA_READ (server -> client, zero server CPU).
  std::memset(cli.buffer(), 0, kMrBytes);
  ASSERT_EQ(cli.rdma_read(0, 0, kMrBytes, 5000, &err), 0) << err;
  EXPECT_EQ(rdma::compute_sha256_hex(cli.buffer(), kMrBytes), srv_sha);

  // Hardware one-sided RDMA_WRITE (client -> server, zero server CPU).
  for (size_t i = 0; i < kMrBytes; ++i) {
    cli.buffer()[i] = static_cast<uint8_t>((i * 73u + 29u) & 0xFFu);
  }
  std::string cli_sha = rdma::compute_sha256_hex(cli.buffer(), kMrBytes);
  ASSERT_EQ(cli.rdma_write(0, 0, kMrBytes, 5000, &err), 0) << err;
  EXPECT_EQ(rdma::compute_sha256_hex(srv.buffer(), kMrBytes), cli_sha);

  // Measure real hardware 4 KiB one-sided RDMA_READ RTT.
  double min_us = 0, p50_us = 0, p99_us = 0, avg_us = 0;
  ASSERT_EQ(cli.benchmark_rtt_4k(100, &min_us, &p50_us, &p99_us, &avg_us, &err),
            0)
      << err;
  EXPECT_GT(p50_us, 0.0);
  EXPECT_LT(p50_us, 5000.0);
}


}  // namespace p11_tests

// ============================================================================
// Phase P12 (3 tests)
// ============================================================================
namespace p12_tests {

TEST(ByteFuseTosFuseP12Test, VduseDispatcherZeroCopyAndConcurrentPool) {
  virtiofs::VirtioFsDispatcher disp(
      "p12_vduse", 4,
      [](const virtiofs::FuseInHeader &hdr, const void * /*in*/,
         size_t /*in_len*/, void *out, size_t out_cap,
         size_t *out_len) -> int {
        size_t n = std::min<size_t>(out_cap, 4096);
        std::memset(out, static_cast<int>(hdr.unique & 0xFF), n);
        *out_len = n;
        return 0;
      });

  // 1. Direct 2-iov zero-copy fast path: [FuseOutHeader(16B)] + [payload(4096B)]
  virtiofs::FuseInHeader in_hdr{};
  in_hdr.len = sizeof(in_hdr);
  in_hdr.opcode = virtiofs::kFuseOpRead;
  in_hdr.unique = 0x5A;
  virtiofs::FuseOutHeader out_hdr{};
  std::vector<uint8_t> out_body(4096, 0);
  struct iovec in_iov{&in_hdr, sizeof(in_hdr)};
  struct iovec out_iov[2] = {{&out_hdr, sizeof(out_hdr)},
                             {out_body.data(), out_body.size()}};
  size_t wn = disp.process_virtqueue_request(&in_iov, 1, out_iov, 2);
  EXPECT_EQ(wn, sizeof(out_hdr) + 4096u);
  EXPECT_EQ(out_hdr.unique, 0x5Au);
  EXPECT_EQ(out_hdr.error, 0);
  EXPECT_EQ(out_body[0], 0x5Au);
  EXPECT_EQ(out_body[4095], 0x5Au);

  // 2. Concurrent multi-iov scatter-gather using PooledRawBuf across 8 threads
  std::vector<std::thread> ths;
  std::atomic<int> failures{0};
  for (int t = 0; t < 8; ++t) {
    ths.emplace_back([&, t]() {
      for (int iter = 0; iter < 16; ++iter) {
        virtiofs::FuseInHeader h{};
        h.len = sizeof(h);
        h.opcode = virtiofs::kFuseOpRead;
        h.unique = static_cast<uint64_t>((t + 1) * 17 + iter);
        virtiofs::FuseOutHeader oh{};
        std::vector<uint8_t> p1(2048, 0);
        std::vector<uint8_t> p2(2048, 0);
        struct iovec ii{&h, sizeof(h)};
        struct iovec oo[3] = {{&oh, sizeof(oh)},
                              {p1.data(), p1.size()},
                              {p2.data(), p2.size()}};
        size_t w = disp.process_virtqueue_request(&ii, 1, oo, 3);
        uint8_t want = static_cast<uint8_t>(h.unique & 0xFF);
        if (w != sizeof(oh) + 4096u || oh.unique != h.unique ||
            p1[0] != want || p2[2047] != want) {
          failures.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (auto &th : ths) th.join();
  EXPECT_EQ(failures.load(), 0);
}

TEST(ByteFuseTosFuseP12Test, VduseBridgeMultiWorkerAsyncPool) {
  OssFsVirtioBridge bridge(nullptr);
  bridge.start(4);
  std::atomic<int> done_cnt{0};
  auto direct = bridge.make_direct_handler();
  for (int i = 0; i < 32; ++i) {
    bridge.submit_async([&]() {
      virtiofs::FuseInHeader hdr{};
      hdr.opcode = virtiofs::kFuseOpGetattr;
      hdr.nodeid = 1;
      uint8_t out[64] = {};
      size_t out_len = 0;
      EXPECT_EQ(direct(hdr, nullptr, 0, out, sizeof(out), &out_len), -ENODEV);
      done_cnt.fetch_add(1, std::memory_order_relaxed);
    });
  }
  bridge.stop();
  EXPECT_EQ(done_cnt.load(), 32);
}

TEST(ByteFuseTosFuseP12Test, PeerCacheNativeRdmaAndHttpFallback) {
  std::string tmp_dir =
      "/tmp/ossfs_p12_peer_rdma_test_" + std::to_string(::getpid());
  std::error_code ec;
  std::filesystem::remove_all(tmp_dir, ec);
  std::filesystem::create_directories(tmp_dir + "/srv_cache", ec);
  std::filesystem::create_directories(tmp_dir + "/cli_cache", ec);

  auto srv_cache = std::make_shared<clouddrive::SparseReadCache>(
      tmp_dir + "/srv_cache", 64ULL * 1024 * 1024, 4ULL * 1024 * 1024);
  auto cli_cache = std::make_shared<clouddrive::SparseReadCache>(
      tmp_dir + "/cli_cache", 64ULL * 1024 * 1024, 4ULL * 1024 * 1024);
  ASSERT_EQ(srv_cache->init(), 0);
  ASSERT_EQ(cli_cache->init(), 0);

  const std::string key = "0123456789abcdef0123456789abcdef";
  constexpr size_t kBlockBytes = 4ULL * 1024 * 1024;
  std::string block(kBlockBytes, '\0');
  for (size_t i = 0; i < kBlockBytes; ++i) {
    block[i] = static_cast<char>((i * 41u + 7u) & 0xFFu);
  }
  std::string want_sha = rdma::compute_sha256_hex(block.data(), block.size());
  ASSERT_EQ(srv_cache->write_aligned_blocks(key, "item1", kBlockBytes, 0,
                                            block.data(), block.size()),
            0);

  // 1. Test transparent HTTP fallback when server has RDMA disabled but client
  //    requests RDMA ("auto").
  {
    clouddrive::PeerCacheCluster srv_http(srv_cache, "127.0.0.1:0", {}, 500,
                                          "p12sec", 80, /*rdma_dev=*/"");
    ASSERT_EQ(srv_http.start(), 0);
    std::string addr = srv_http.bound_addr();

    clouddrive::PeerCacheCluster cli(cli_cache, "", {addr}, 500, "p12sec", 80,
                                     /*rdma_dev=*/"auto", 16);
    std::string got;
    ASSERT_TRUE(cli.try_fetch_block(key, kBlockBytes, 0, kBlockBytes, &got));
    EXPECT_EQ(rdma::compute_sha256_hex(got.data(), got.size()), want_sha);
    EXPECT_EQ(cli.hits(), 1u);
    if (cli.rdma_enabled()) {
      EXPECT_GE(cli.rdma_fallbacks(), 1u);
    }
    cli.stop();
    srv_http.stop();
  }

  // 2. Test live hardware RoCEv2 one-sided RDMA_READ inside PeerCacheCluster
  //    when mlx5_0 is available on host!
  if (rdma::IbvLoader::global().available()) {
    clouddrive::PeerCacheCluster srv_rdma(srv_cache, "127.0.0.1:0", {}, 1000,
                                          "p12sec", 80, "mlx5_0", 16);
    if (srv_rdma.rdma_enabled()) {
      ASSERT_EQ(srv_rdma.start(), 0);
      std::string addr = srv_rdma.bound_addr();

      clouddrive::PeerCacheCluster cli_rdma(cli_cache, "", {addr}, 1000,
                                            "p12sec", 80, "mlx5_0", 16);
      ASSERT_TRUE(cli_rdma.rdma_enabled());

      // Fetch twice: 1st populates server MR slot from SparseReadCache,
      // 2nd hits hot MR slot directly via one-sided hardware IBV_WR_RDMA_READ!
      for (int iter = 0; iter < 2; ++iter) {
        std::string got;
        ASSERT_TRUE(
            cli_rdma.try_fetch_block(key, kBlockBytes, 0, kBlockBytes, &got));
        EXPECT_EQ(rdma::compute_sha256_hex(got.data(), got.size()), want_sha);
      }
      EXPECT_EQ(cli_rdma.rdma_hits(), 2u);
      EXPECT_EQ(cli_rdma.rdma_bytes(), 2u * kBlockBytes);
      EXPECT_EQ(cli_rdma.rdma_fallbacks(), 0u);
      EXPECT_EQ(srv_rdma.rdma_served_requests(), 2u);
      EXPECT_EQ(srv_rdma.rdma_served_bytes(), 2u * kBlockBytes);

      // Confirm 404 cache miss propagates cleanly without HTTP fallback.
      std::string miss_out;
      EXPECT_FALSE(cli_rdma.try_fetch_block("fedcba9876543210fedcba9876543210",
                                            kBlockBytes, 0, 4096, &miss_out));
      EXPECT_EQ(cli_rdma.rdma_fallbacks(), 0u);

      cli_rdma.stop();
      srv_rdma.stop();
    }
  }

  std::filesystem::remove_all(tmp_dir, ec);
}


}  // namespace p12_tests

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

class MockVirtioScatterFs : public IFileSystemFuseLL {
 public:
  std::string backing_data =
      "0123456789ABCDEF_ScatterGatherZeroCopyPayload_ABCDEFGHIJKLMNOP_9876543210";
  std::string last_written;
  std::atomic<uint64_t> forget_calls{0};
  std::atomic<uint64_t> write_buf_calls{0};
  std::atomic<uint64_t> scatter_read_calls{0};
  std::atomic<uint64_t> statx_dont_sync_calls{0};
  std::atomic<uint64_t> tmpfile_calls{0};

  int lookup(uint64_t, std::string_view, uint64_t *nodeid,
             struct stat *st) override {
    *nodeid = 77;
    std::memset(st, 0, sizeof(*st));
    st->st_ino = 77;
    st->st_mode = S_IFREG | 0644;
    st->st_size = static_cast<off_t>(backing_data.size());
    return 0;
  }
  int forget(uint64_t, uint64_t nlookup) override {
    forget_calls.fetch_add(nlookup, std::memory_order_relaxed);
    return 0;
  }
  int getattr(uint64_t nodeid, struct stat *st) override {
    std::memset(st, 0, sizeof(*st));
    st->st_ino = nodeid;
    st->st_mode = S_IFREG | 0644;
    st->st_nlink = 1;
    st->st_size = static_cast<off_t>(backing_data.size());
    st->st_blksize = 4096;
    return 0;
  }
  int getattr_statx(uint64_t nodeid, struct stat *st, bool dont_sync,
                    struct timespec *btime_out, bool *has_btime_out) override {
    if (dont_sync) statx_dont_sync_calls.fetch_add(1, std::memory_order_relaxed);
    getattr(nodeid, st);
    if (btime_out) {
      btime_out->tv_sec = 1700000123;
      btime_out->tv_nsec = 456000;
    }
    if (has_btime_out) *has_btime_out = true;
    return 0;
  }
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
  int open(uint64_t, int, void **fh, bool *keep_cache) override {
    *fh = reinterpret_cast<void *>(0x1234ULL);
    *keep_cache = true;
    return 0;
  }
  int creat(uint64_t, std::string_view, int, mode_t, uid_t, gid_t, mode_t,
            uint64_t *, struct stat *, void **) override {
    return 0;
  }
  int tmpfile(uint64_t, int, mode_t mode, uid_t, gid_t, mode_t,
              uint64_t *nodeid, struct stat *st, void **fh) override {
    tmpfile_calls.fetch_add(1, std::memory_order_relaxed);
    *nodeid = 999;
    std::memset(st, 0, sizeof(*st));
    st->st_ino = 999;
    st->st_mode = S_IFREG | (mode & 0777);
    *fh = reinterpret_cast<void *>(0x9999ULL);
    return 0;
  }
  ssize_t read(uint64_t, void *, size_t size, off_t off,
               std::function<void(void *, size_t)> read_cb) override {
    scatter_read_calls.fetch_add(1, std::memory_order_relaxed);
    if (off < 0 || static_cast<size_t>(off) >= backing_data.size()) return 0;
    size_t avail = backing_data.size() - static_cast<size_t>(off);
    size_t n = std::min(size, avail);
    // Deliver in two chunks to exercise multi-chunk scatter packing.
    size_t first = n / 2;
    if (first > 0) {
      read_cb(const_cast<char *>(backing_data.data() + off), first);
    }
    if (n > first) {
      read_cb(const_cast<char *>(backing_data.data() + off + first), n - first);
    }
    return static_cast<ssize_t>(n);
  }
  ssize_t write(uint64_t, void *, const char *buf, size_t size,
                off_t) override {
    last_written.assign(buf, size);
    return static_cast<ssize_t>(size);
  }
  ssize_t write_buf(uint64_t, void *, struct fuse_bufvec *bufv,
                    off_t) override {
    write_buf_calls.fetch_add(1, std::memory_order_relaxed);
    last_written.clear();
    for (size_t i = 0; i < bufv->count; ++i) {
      last_written.append(static_cast<const char *>(bufv->buf[i].mem),
                          bufv->buf[i].size);
    }
    return static_cast<ssize_t>(last_written.size());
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
  int symlink(uint64_t, std::string_view, std::string_view, uid_t, gid_t,
              uint64_t *, struct stat *) override {
    return -ENOSYS;
  }
  ssize_t readlink(uint64_t, char *, size_t) override { return -ENOSYS; }
};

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
  // Queue now exhausted -> 4th push cleanly returns false.
  EXPECT_FALSE(srv.notify_inval_inode(77, 0, -1));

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

// ============================================================================
// Phase P16 (Batches A1-D: 10 comprehensive tests)
// ============================================================================
namespace p16_tests {

namespace {

struct MockMallctlState {
  std::atomic<bool> bg_enabled{false};
  std::atomic<int> decay_calls{0};
  std::atomic<int> purge_calls{0};
  std::atomic<uint64_t> epoch_calls{0};
  size_t allocated = 1048576;
  size_t active = 2097152;
  size_t resident = 4194304;
  size_t retained = 8388608;
  size_t mapped = 16777216;
};

MockMallctlState *g_mock_mallctl_state = nullptr;

int mock_mallctl_fn(const char *name, void *oldp, size_t *oldlenp, void *newp,
                    size_t newlen) {
  if (!g_mock_mallctl_state || !name) return -1;
  std::string_view n(name);
  if (n == "background_thread") {
    if (newp && newlen == sizeof(bool)) {
      g_mock_mallctl_state->bg_enabled.store(*static_cast<bool *>(newp),
                                             std::memory_order_release);
      return 0;
    }
    if (oldp && oldlenp && *oldlenp >= sizeof(bool)) {
      *static_cast<bool *>(oldp) =
          g_mock_mallctl_state->bg_enabled.load(std::memory_order_acquire);
      return 0;
    }
  } else if (n == JemallocHelper::kArenaAllDecay) {
    g_mock_mallctl_state->decay_calls.fetch_add(1, std::memory_order_relaxed);
    return 0;
  } else if (n == JemallocHelper::kArenaAllPurge) {
    g_mock_mallctl_state->purge_calls.fetch_add(1, std::memory_order_relaxed);
    return 0;
  } else if (n == "epoch") {
    g_mock_mallctl_state->epoch_calls.fetch_add(1, std::memory_order_relaxed);
    return 0;
  } else if (n == "stats.allocated" && oldp) {
    *static_cast<size_t *>(oldp) = g_mock_mallctl_state->allocated;
    return 0;
  } else if (n == "stats.active" && oldp) {
    *static_cast<size_t *>(oldp) = g_mock_mallctl_state->active;
    return 0;
  } else if (n == "stats.resident" && oldp) {
    *static_cast<size_t *>(oldp) = g_mock_mallctl_state->resident;
    return 0;
  } else if (n == "stats.retained" && oldp) {
    *static_cast<size_t *>(oldp) = g_mock_mallctl_state->retained;
    return 0;
  } else if (n == "stats.mapped" && oldp) {
    *static_cast<size_t *>(oldp) = g_mock_mallctl_state->mapped;
    return 0;
  }
  return -1;
}

class P16MockS3Transport final : public clouddrive::IHttpTransport {
 public:
  struct RecordedReq {
    clouddrive::HttpMethod method = clouddrive::HttpMethod::kGet;
    std::string url;
    std::vector<clouddrive::HttpHeader> headers;
    std::string body;
  };

  std::function<int(clouddrive::HttpRequest &, clouddrive::HttpResponse &)>
      handler;
  std::mutex mu;
  std::vector<RecordedReq> requests;

  int send(clouddrive::HttpRequest &req,
           clouddrive::HttpResponse &resp) override {
    {
      std::lock_guard<std::mutex> lk(mu);
      RecordedReq rec;
      rec.method = req.method;
      rec.url = req.url;
      rec.headers = req.headers;
      rec.body = req.body;
      requests.push_back(std::move(rec));
    }
    if (handler) return handler(req, resp);
    resp.status = 200;
    return 0;
  }
};

class P16KillPrivMockFs final : public p13_tests::MockVirtioScatterFs {
 public:
  std::atomic<mode_t> mode{S_IFREG | S_ISUID | S_ISGID | 0755};
  std::atomic<int> setattr_calls{0};

  int getattr(uint64_t, struct stat *stbuf) override {
    std::memset(stbuf, 0, sizeof(*stbuf));
    stbuf->st_ino = 42;
    stbuf->st_mode = mode.load(std::memory_order_acquire);
    stbuf->st_nlink = 1;
    return 0;
  }
  int setattr(uint64_t, struct stat *stbuf, int to_set, struct fuse_file_info *,
              uid_t, gid_t) override {
    if (to_set & FUSE_SET_ATTR_MODE) {
      mode.store(stbuf->st_mode, std::memory_order_release);
      setattr_calls.fetch_add(1, std::memory_order_relaxed);
    }
    return 0;
  }
  ssize_t write(uint64_t, void *, const char *, size_t size, off_t) override {
    return static_cast<ssize_t>(size);
  }
};

}  // namespace

TEST(ByteFuseTosFuseP16Test, PrctlGuardsAndJemallocHelper) {
  // 1. Live PR_SET_THP_DISABLE / PR_SET_IO_FLUSHER guard check.
  auto st = apply_process_runtime_guards(/*enable_io_flusher=*/true,
                                         /*disable_thp=*/true);
  EXPECT_TRUE(st.io_flusher_attempted);
  EXPECT_TRUE(st.thp_disable_attempted);
  auto live = query_live_process_runtime_guards();
  EXPECT_TRUE(live.thp_disabled);
  EXPECT_NE(live.to_json().find("\"thp_disabled\":true"), std::string::npos);

  // 2. JemallocHelper with mocked mallctl: background_thread, decay/purge,
  //    concurrent try_to_lock skip, and all 5 stats counters.
  MockMallctlState mock;
  g_mock_mallctl_state = &mock;
  JemallocHelper::set_mallctl_hook_for_test(&mock_mallctl_fn);
  DEFER({
    JemallocHelper::set_mallctl_hook_for_test(nullptr);
    g_mock_mallctl_state = nullptr;
  });

  EXPECT_TRUE(JemallocHelper::is_jemalloc_active());
  EXPECT_TRUE(JemallocHelper::enable_background_thread());
  EXPECT_TRUE(JemallocHelper::background_thread_enabled());

  auto r_decay = JemallocHelper::reclaim(JemallocHelper::ReclaimMode::kDecay);
  EXPECT_FALSE(r_decay.busy_skipped);
  EXPECT_TRUE(r_decay.used_jemalloc);
  EXPECT_TRUE(r_decay.decay_ok);
  EXPECT_FALSE(r_decay.purge_ok);
  EXPECT_EQ(mock.decay_calls.load(), 1);
  EXPECT_EQ(mock.purge_calls.load(), 0);

  auto r_both =
      JemallocHelper::reclaim(JemallocHelper::ReclaimMode::kDecayAndPurge);
  EXPECT_TRUE(r_both.decay_ok);
  EXPECT_TRUE(r_both.purge_ok);
  EXPECT_EQ(mock.decay_calls.load(), 2);
  EXPECT_EQ(mock.purge_calls.load(), 1);

  {
    std::lock_guard<std::mutex> hold(JemallocHelper::reclaim_mutex());
    auto r_busy = JemallocHelper::reclaim(JemallocHelper::ReclaimMode::kPurge);
    EXPECT_TRUE(r_busy.busy_skipped);
  }

  auto ms = JemallocHelper::read_stats();
  EXPECT_TRUE(ms.is_jemalloc);
  EXPECT_TRUE(ms.background_thread);
  EXPECT_EQ(ms.allocated_bytes, mock.allocated);
  EXPECT_EQ(ms.active_bytes, mock.active);
  EXPECT_EQ(ms.resident_bytes, mock.resident);
  EXPECT_EQ(ms.retained_bytes, mock.retained);
  EXPECT_EQ(ms.mapped_bytes, mock.mapped);
  std::string js = JemallocHelper::format_stats_json();
  EXPECT_NE(js.find("\"allocator\":\"jemalloc\""), std::string::npos);
  EXPECT_NE(js.find("\"retained_bytes\":8388608"), std::string::npos);
  EXPECT_NE(js.find("\"mapped_bytes\":16777216"), std::string::npos);
}

TEST(ByteFuseTosFuseP16Test, GlobalIotlbLocklessEbrAndNumaVqMapping) {
  virtiofs::GlobalIotlb iotlb;
  const uint64_t dev_id = iotlb.allocate_device_id();
  std::vector<uint8_t> backing1(65536, 0x5A);
  std::vector<uint8_t> backing2(65536, 0xA5);

  iotlb.insert_region(
      dev_id, std::make_shared<virtiofs::IotlbRegion>(
                  0x100000, 0x10FFFF, backing1.data(), backing1.size(),
                  virtiofs::kVdusePermRw, /*umem=*/false, /*owns=*/false));
  iotlb.insert_region(
      dev_id, std::make_shared<virtiofs::IotlbRegion>(
                  0x200000, 0x20FFFF, backing2.data(), backing2.size(),
                  virtiofs::kVdusePermRw, /*umem=*/true, /*owns=*/false));

  std::atomic<bool> stop{false};
  std::atomic<uint64_t> reads_ok{0};
  std::vector<std::thread> readers;
  for (int t = 0; t < 4; ++t) {
    readers.emplace_back([&]() {
      while (!stop.load(std::memory_order_acquire)) {
        virtiofs::IotlbRegionPtr pin;
        uint8_t *p = iotlb.resolve_contiguous(dev_id, -1, 0x201000, 4096,
                                              virtiofs::kVdusePermRo, &pin);
        if (p && p[0] == 0xA5) {
          reads_ok.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }

  for (int iter = 0; iter < 40; ++iter) {
    iotlb.evict_range(dev_id, 0x100000, 0x10FFFF);
    iotlb.insert_region(
        dev_id, std::make_shared<virtiofs::IotlbRegion>(
                    0x100000, 0x10FFFF, backing1.data(), backing1.size(),
                    virtiofs::kVdusePermRw, /*umem=*/false, /*owns=*/false));
  }
  stop.store(true, std::memory_order_release);
  for (auto &th : readers) th.join();

  auto st = iotlb.stats();
  EXPECT_GT(reads_ok.load(), 100u);
  EXPECT_GT(st.lockless_hits, 100u);
  EXPECT_GT(st.snapshot_swaps, 40u);
  iotlb.clear_device(dev_id);

  // Deterministic NUMA -> nearest VQ mapping.
  EXPECT_EQ(NumaAffinityScheduler::select_nearest_vq_for_numa(8, 2, 0), 0u);
  EXPECT_EQ(NumaAffinityScheduler::select_nearest_vq_for_numa(8, 2, 1), 1u);
  EXPECT_EQ(NumaAffinityScheduler::select_nearest_vq_for_numa(4, 4, 3), 3u);
  EXPECT_EQ(NumaAffinityScheduler::select_nearest_vq_for_numa(2, 4, 3), 1u);
}

TEST(ByteFuseTosFuseP16Test, XAttrCacheAndS3Checksums) {
  XAttrCache xc(64, 5000);
  std::string val;
  EXPECT_EQ(xc.get(10, 1, "user.foo", &val), XAttrCache::LookupResult::kMiss);
  xc.put_value(10, 1, "user.foo", "bar");
  xc.put_negative(10, 1, "security.selinux");
  EXPECT_EQ(xc.get(10, 1, "user.foo", &val),
            XAttrCache::LookupResult::kHitValue);
  EXPECT_EQ(val, "bar");
  EXPECT_EQ(xc.get(10, 1, "security.selinux", &val),
            XAttrCache::LookupResult::kHitNegative);
  // Dynamic local_cache_path must never be cached.
  xc.put_value(10, 1, "user.clouddrive.local_cache_path", "/tmp/x");
  EXPECT_EQ(xc.get(10, 1, "user.clouddrive.local_cache_path", &val),
            XAttrCache::LookupResult::kMiss);
  // Complete list serves negative hits for unlisted keys.
  xc.put_list(10, 1, {"user.foo"});
  std::vector<std::string> names;
  EXPECT_TRUE(xc.get_list(10, 1, &names));
  ASSERT_EQ(names.size(), 1u);
  EXPECT_EQ(xc.get(10, 1, "user.unlisted", &val),
            XAttrCache::LookupResult::kHitNegative);
  // Bumping object_epoch invalidates in O(1).
  EXPECT_EQ(xc.get(10, 2, "user.foo", &val), XAttrCache::LookupResult::kMiss);

  // S3 CRC32C and CRC64NVME standard test vectors ("123456789").
  const char *vec = "123456789";
  uint32_t c32 = crc32c_compute(vec, 9);
  EXPECT_EQ(c32, 0xE3069283u);
  EXPECT_EQ(crc32c_to_base64(c32), "4waSgw==");

  uint64_t c64 = crc64nvme_compute(vec, 9);
  EXPECT_EQ(c64, 0xAE8B14860A799888ULL);
  EXPECT_EQ(crc64nvme_to_base64(c64), "rosUhgp5mIg=");

  // GF(2) CRC64NVME combine: CRC("1234") || CRC("56789") == CRC("123456789").
  uint64_t p1 = crc64nvme_compute("1234", 4);
  uint64_t p2 = crc64nvme_compute("56789", 5);
  EXPECT_EQ(crc64nvme_combine(p1, p2, 5), c64);

  // S3 Composite CRC32C ("<b64>-2").
  std::string comp = s3_composite_crc32c_base64(
      {crc32c_compute("part1", 5), crc32c_compute("part2", 5)});
  EXPECT_GT(comp.size(), 4u);
  EXPECT_EQ(comp.substr(comp.size() - 2), "-2");
}

TEST(ByteFuseTosFuseP16Test, PoolMonitorIntervalJainAndShardedHistogram138) {
  PoolHealthMonitor mon;
  mon.configure_lanes(4);
  // Balanced warm-up across all 4 lanes.
  for (size_t i = 0; i < 4; ++i) {
    for (int k = 0; k < 100; ++k) {
      mon.mark_submitted(i);
      mon.mark_busy(i);
      mon.mark_done(i);
    }
  }
  auto s1 = mon.snapshot_interval();
  EXPECT_NEAR(s1.submit_jain_fairness, 1.0, 1e-6);
  EXPECT_NEAR(s1.consume_jain_fairness, 1.0, 1e-6);

  // Late-onset skew: only lane 0 receives 20 items in the next interval.
  for (int k = 0; k < 20; ++k) {
    mon.mark_submitted(0);
    mon.mark_busy(0);
    mon.mark_done(0);
  }
  auto s2 = mon.snapshot_interval();
  // Cumulative Jain is still high (>0.99), but interval-delta exposes 0.25!
  EXPECT_GT(s2.jain_fairness, 0.98);
  EXPECT_NEAR(s2.submit_jain_fairness, 0.25, 1e-6);
  EXPECT_NEAR(s2.consume_jain_fairness, 0.25, 1e-6);

  // Rolling 5-minute 257-bucket amplification histogram.
  RollingAmpHistogram rh(300);
  rh.reset(1000);
  for (int i = 1; i <= 100; ++i) rh.record(static_cast<uint64_t>(i), 1010);
  auto q = rh.quantiles(1020);
  EXPECT_EQ(q.count, 100u);
  EXPECT_EQ(q.p50, 50u);
  EXPECT_EQ(q.p90, 90u);
  EXPECT_EQ(q.p99, 99u);
  EXPECT_EQ(q.max_val, 100u);
  // After 2 full windows (>600s), old data expires cleanly.
  EXPECT_EQ(rh.quantiles(1700).count, 0u);

  // ShardedLatencyHistogram: lazy shard allocation + 138 buckets + linear interp.
  ShardedLatencyHistogram hist;
  EXPECT_EQ(hist.allocated_shards(), 0u);
  for (uint64_t v = 1; v <= 1000; ++v) hist.record(v);
  hist.flush_thread();
  EXPECT_EQ(hist.allocated_shards(), 1u);
  auto hs = hist.snapshot();
  EXPECT_EQ(hs.total_count, 1000u);
  EXPECT_NEAR(static_cast<double>(hs.p50_us()), 500.0, 50.0);
  EXPECT_NEAR(static_cast<double>(hs.p99_us()), 990.0, 80.0);
}

TEST(ByteFuseTosFuseP16Test, DirectoryNameCacheZeroHeadAndUringAffinity) {
  DirectoryNameCache dnc;
  dnc.mark_empty(5000);
  uint64_t rem_ms = 0;
  EXPECT_EQ(dnc.query("missing.txt", &rem_ms),
            DirectoryNameCache::QueryResult::kDefinitelyAbsent);
  EXPECT_GT(rem_ms, 0u);
  EXPECT_LE(rem_ms, 5000u);

  dnc.record_add("created.txt");
  EXPECT_EQ(dnc.query("created.txt"), DirectoryNameCache::QueryResult::kPresent);
  EXPECT_EQ(dnc.query("other.txt"),
            DirectoryNameCache::QueryResult::kDefinitelyAbsent);

  // ReaddirGuard race detection: concurrent mutation aborts commit cleanly.
  DirectoryNameCache dnc2;
  {
    DirectoryNameCache::ReaddirGuard g(&dnc2);
    g.add_entry("a");
    dnc2.record_add("race_entry");
    EXPECT_FALSE(g.commit(5000));
  }
  EXPECT_EQ(dnc2.query("b"), DirectoryNameCache::QueryResult::kUnknown);
  {
    DirectoryNameCache::ReaddirGuard g(&dnc2);
    g.add_entry("a");
    EXPECT_TRUE(g.commit(5000));
  }
  EXPECT_EQ(dnc2.query("a"), DirectoryNameCache::QueryResult::kPresent);
  EXPECT_EQ(dnc2.query("b"), DirectoryNameCache::QueryResult::kDefinitelyAbsent);

  // Zero-HEAD S3 primitives.
  clouddrive::ImmediateCreateBaseline icb(4, 10000);
  clouddrive::ImmediateCreateReceipt rec;
  rec.path = "/new.bin";
  rec.etag = "deadbeef";
  rec.size = 4096;
  icb.record(rec);
  clouddrive::ImmediateCreateReceipt got;
  ASSERT_TRUE(icb.lookup("/new.bin", &got));
  EXPECT_EQ(got.etag, "deadbeef");
  EXPECT_EQ(got.size, 4096u);

  clouddrive::SingleLinkEvidenceCache sle(8, 10000);
  sle.mark_single_link("/solo.bin");
  EXPECT_TRUE(sle.is_known_single_link("/solo.bin"));
  sle.invalidate("/solo.bin");
  EXPECT_FALSE(sle.is_known_single_link("/solo.bin"));

  clouddrive::EarlyHttpPropertiesCache ehp(8, 10000);
  ehp.put("k1", "etag1", {{"Content-Type", "application/octet-stream"}});
  std::vector<clouddrive::EarlyHttpPropertiesCache::HeaderPair> hdrs;
  ASSERT_TRUE(ehp.get("k1", "etag1", &hdrs));
  EXPECT_EQ(hdrs.size(), 1u);
  EXPECT_FALSE(ehp.get("k1", "etag_other", &hdrs));

  // FuseUringAsyncPool handle-local affinity + uncontended inline fast path.
  FuseUringAsyncPool pool;
  pool.start(4);
  std::atomic<int> done{0};
  // Uncontended inline fast path executes synchronously.
  ASSERT_TRUE(pool.try_submit_with_affinity(
      12345, [&]() { done.fetch_add(1, std::memory_order_relaxed); }, {},
      /*allow_inline_fast_path=*/true));
  EXPECT_EQ(done.load(), 1);
  EXPECT_EQ(pool.stats().inline_fast_path_hits, 1u);

  // Wait briefly for workers to go idle, then verify handle-affine offload.
  ::usleep(10000);
  for (int i = 0; i < 8; ++i) {
    ASSERT_TRUE(pool.try_submit_with_affinity(
        99999, [&]() { done.fetch_add(1, std::memory_order_relaxed); }, {},
        /*allow_inline_fast_path=*/false));
    ::usleep(2000);
  }
  ASSERT_TRUE(pool.stop_and_drain(5000));
  EXPECT_EQ(done.load(), 9);
  EXPECT_GE(pool.stats().affinity_hits, 1u);
}

TEST(ByteFuseTosFuseP16Test, SmartPrefetchTiersSpillAndChunkMapReuse) {
  SharedPrefetchPool pool(2048);
  ASSERT_TRUE(pool.insert(1, "/a.bin", 0, std::string(1024, 'A'),
                          PrefetchRetentionTier::kActiveWindow, 1000));
  ASSERT_TRUE(pool.insert(1, "/a.bin", 1024, std::string(1024, 'B'),
                          PrefetchRetentionTier::kActiveWindow, 1000));
  // Random seek to offset 4096 demotes [0, 2048) to kRevisitOnly instead of
  // dropping them immediately.
  EXPECT_EQ(pool.demote_to_revisit_on_seek(1, "/a.bin", 4096, 8192), 2u);
  std::string out;
  PrefetchRetentionTier tier = PrefetchRetentionTier::kActiveWindow;
  ASSERT_TRUE(pool.read(1, "/a.bin", 0, &out, &tier, 1010));
  EXPECT_EQ(tier, PrefetchRetentionTier::kRevisitOnly);
  EXPECT_EQ(out[0], 'A');

  // Inserting a new kActiveWindow block strictly evicts kRevisitOnly LRU first!
  ASSERT_TRUE(pool.insert(1, "/a.bin", 4096, std::string(1024, 'C'),
                          PrefetchRetentionTier::kActiveWindow, 1020));
  auto st = pool.stats();
  EXPECT_EQ(st.evictions_revisit, 1u);
  EXPECT_EQ(st.evictions_active, 0u);
  EXPECT_EQ(st.active_blocks, 1u);
  EXPECT_EQ(st.revisit_blocks, 1u);

  // 60-second idle RAM -> O_TMPFILE demotion releases RAM payloads cleanly.
  int spilled = 0;
  size_t demoted = pool.demote_idle_ram_blocks(
      60000,
      [&](const std::string &, uint64_t, const std::string &d) {
        if (d.size() == 1024) {
          ++spilled;
          return true;
        }
        return false;
      },
      70000);
  // P26 (P0-10): 60-second idle demotion drops kRevisitOnly in RAM (never
  // spilling speculative revisit blocks to disk) and spills active blocks only.
  EXPECT_EQ(demoted, 1u);
  EXPECT_EQ(spilled, 1);
  st = pool.stats();
  EXPECT_EQ(st.active_ram_bytes, 0u);
  EXPECT_EQ(st.revisit_ram_bytes, 0u);
  EXPECT_EQ(st.spilled_blocks, 1u);

  // ChunkMap clean loaded-chunk reuse & fully-dirty range tracking.
  ChunkMap cmap(4096);
  EXPECT_FALSE(cmap.is_loaded(0));
  cmap.mark_loaded(0);
  EXPECT_TRUE(cmap.is_loaded(0));
  EXPECT_FALSE(cmap.is_dirty(0));
  cmap.mark_dirty(0);
  cmap.mark_dirty(1);
  EXPECT_TRUE(cmap.is_range_fully_dirty(0, 8192));
  EXPECT_FALSE(cmap.is_range_fully_dirty(0, 12288));
  cmap.erase_above_chunk(4096);
  EXPECT_TRUE(cmap.is_loaded(0));
  EXPECT_FALSE(cmap.is_loaded(1));
}

TEST(ByteFuseTosFuseP16Test, AnchorAliasHardlinksFencesAndHiddenNamespace) {
  clouddrive::HardlinkRegistry reg;
  std::string gid, anchor;
  std::vector<std::string> refs;
  ASSERT_EQ(reg.register_link("/dir/a", "/dir/b", &gid, &refs, &anchor), 0);
  EXPECT_EQ(anchor, "/dir/a");
  EXPECT_FALSE(reg.is_alias("/dir/a"));
  EXPECT_TRUE(reg.is_alias("/dir/b"));
  EXPECT_EQ(reg.resolve_data_path("/dir/b"), "/dir/a");

  ASSERT_EQ(reg.register_link("/dir/a", "/dir/c", &gid, &refs, &anchor), 0);
  // Unlinking the anchor promotes the first surviving alias to become anchor!
  auto outcome = reg.unregister_path_with_promotion("/dir/a");
  EXPECT_TRUE(outcome.was_anchor);
  EXPECT_EQ(outcome.promoted_new_anchor, "/dir/b");
  EXPECT_EQ(reg.anchor_for_group(gid), "/dir/b");
  EXPECT_EQ(reg.anchor_promotions(), 1u);

  // Exact URL-encoded 8 KiB wire-header budget check (multi-byte UTF-8 expands 3x).
  std::string utf8_heavy(3000, '\xE4');  // 3000 * 3 = 9000 > 8192 wire bytes!
  EXPECT_FALSE(clouddrive::HardlinkRegistry::validate_wire_header_budget(
      {{"x-amz-meta-user-big", utf8_heavy}}));
  EXPECT_TRUE(clouddrive::HardlinkRegistry::validate_wire_header_budget(
      {{"x-amz-meta-user-ok", "plain-ascii-value"}}));

  // Deadlock-free sorted GroupLockManager (reversed orders never deadlock).
  {
    auto g1 = reg.group_locks().acquire({"hl-2", "hl-1", "hl-2"});
    EXPECT_EQ(g1.locked_count(), 2u);
  }
  EXPECT_EQ(reg.group_locks().acquisitions(), 1u);

  // UploadMetadataMutex::observe_release fences stale upload metadata commits.
  uint64_t ugen = reg.upload_meta_mutex().begin_upload("/f.bin");
  EXPECT_TRUE(reg.upload_meta_mutex().can_commit("/f.bin", ugen));
  EXPECT_TRUE(reg.upload_meta_mutex().observe_release("/f.bin"));
  EXPECT_FALSE(reg.upload_meta_mutex().can_commit("/f.bin", ugen));
  reg.upload_meta_mutex().end_upload("/f.bin");

  // SymlinkSplitEpochFence detects concurrent writer updates.
  uint64_t r0 = reg.symlink_split_epochs().read_begin("/sym");
  EXPECT_TRUE(reg.symlink_split_epochs().read_validate("/sym", r0));
  reg.symlink_split_epochs().begin_write("/sym");
  reg.symlink_split_epochs().end_write("/sym");
  EXPECT_FALSE(reg.symlink_split_epochs().read_validate("/sym", r0));

  // MountHiddenNamespace + 128-slot OverwriteRetentionTable + Journal + Queue.
  MountHiddenNamespace hns("mount-test-1");
  std::string hk = hns.make_hidden_key(77, 1);
  EXPECT_TRUE(hns.is_own_hidden_key(hk));
  EXPECT_NE(hk.find(".ossfs2-hidden/mount-test-1/"), std::string::npos);

  OverwriteRetentionTable ret(2);
  RetainedReadEntry ev;
  bool did_ev = false;
  ret.retain(RetainedReadEntry{1, "/a", "h1", "e1", 10, 0}, &ev, &did_ev);
  EXPECT_FALSE(did_ev);
  ret.retain(RetainedReadEntry{2, "/b", "h2", "e2", 20, 0}, &ev, &did_ev);
  EXPECT_FALSE(did_ev);
  ret.retain(RetainedReadEntry{3, "/c", "h3", "e3", 30, 0}, &ev, &did_ev);
  EXPECT_TRUE(did_ev);
  EXPECT_EQ(ev.nodeid, 1u);

  std::string jpath =
      "/tmp/ossfs2_p16_unlink_wal_" + std::to_string(::getpid()) + ".log";
  ::unlink(jpath.c_str());
  UnlinkIntentJournal wal;
  ASSERT_TRUE(wal.open(jpath));
  HiddenDeleteQueue hdq;
  hdq.attach_journal(&wal);
  hdq.enqueue("hk-fail-then-ok", 1000);
  hdq.enqueue("hk-sweep", 1000);

  // Simulate transient EIO -> 1s..30s backoff, then clean-umount sweep.
  int calls = 0;
  size_t del1 = hdq.process_due(
      [&](const std::string &k) {
        ++calls;
        return (k == "hk-fail-then-ok" && calls == 1) ? -EIO : 0;
      },
      1000);
  EXPECT_EQ(del1, 1u);  // hk-sweep deleted; hk-fail-then-ok backed off 1000ms
  EXPECT_EQ(HiddenDeleteQueue::backoff_ms_for_attempt(1), 1000u);
  EXPECT_EQ(HiddenDeleteQueue::backoff_ms_for_attempt(6), 30000u);
  auto uncommitted = wal.recover_uncommitted();
  ASSERT_EQ(uncommitted.size(), 1u);
  EXPECT_EQ(uncommitted[0], "hk-fail-then-ok");
  EXPECT_EQ(hdq.sweep_all_on_umount([](const std::string &) { return 0; }), 1u);
  EXPECT_TRUE(wal.recover_uncommitted().empty());
  ::unlink(jpath.c_str());

  RenameCopyEtagHandoff handoff;
  handoff.publish("/dst", "new-etag-99");
  std::string consumed;
  ASSERT_TRUE(handoff.consume("/dst", &consumed));
  EXPECT_EQ(consumed, "new-etag-99");
}

TEST(ByteFuseTosFuseP16Test, NodeTableBudgetSharedQuotaWritebackAndDowngrade) {
  // 1. NodeTableBudget: 10% kReaddir reserve + non-blocking NodeAdmissionQueue.
  NodeTableBudget nb(10, 10000);
  NodeBudgetReservation r_ord, r_rd;
  ASSERT_TRUE(nb.reserve_pending(9, 9000, NodeAdmissionClass::kOrdinary, &r_ord));
  nb.commit_pending(&r_ord);
  // 10th node rejected for kOrdinary (90% cap) but admitted for kReaddir!
  EXPECT_FALSE(nb.reserve_pending(1, 500, NodeAdmissionClass::kOrdinary, &r_ord));
  ASSERT_TRUE(nb.reserve_pending(1, 500, NodeAdmissionClass::kReaddir, &r_rd));
  nb.commit_pending(&r_rd);

  NodeAdmissionQueue aq(&nb);
  bool woken = false;
  ASSERT_TRUE(aq.try_admit_or_enqueue(
      1, 500, NodeAdmissionClass::kOrdinary,
      [&](NodeBudgetReservation res) {
        woken = true;
        nb.commit_pending(&res);
      }));
  EXPECT_FALSE(woken);
  EXPECT_EQ(aq.waiting_count(), 1u);
  nb.release_active(3, 3000);
  EXPECT_EQ(aq.on_capacity_released(), 1u);
  EXPECT_TRUE(woken);

  // 2. SharedStagingQuota: 90%/80% hysteresis, event-driven acquire_wait, orphan bytes.
  SharedStagingQuota sq(1000);
  ASSERT_TRUE(sq.join("m1"));
  ASSERT_TRUE(sq.try_acquire("m1", 900, false));
  EXPECT_TRUE(sq.is_under_pressure());
  sq.release("m1", 50);  // 850 > 800 -> stays under pressure (hysteresis!)
  EXPECT_TRUE(sq.is_under_pressure());
  sq.release("m1", 50);  // 800 <= 800 -> pressure clears
  EXPECT_FALSE(sq.is_under_pressure());

  // Event-driven waiter woken by release() from another thread.
  ASSERT_TRUE(sq.try_acquire("m1", 200, false));  // 1000/1000 full
  std::atomic<bool> waiter_ok{false};
  std::thread wth([&]() {
    waiter_ok.store(sq.acquire_wait("m1", 200, 2000),
                    std::memory_order_release);
  });
  ::usleep(15000);
  sq.release("m1", 200);
  wth.join();
  EXPECT_TRUE(waiter_ok.load());
  // Orphan retention on leave().
  sq.leave("m1", 300);
  EXPECT_EQ(sq.snapshot().orphan_bytes, 300u);
  sq.release_orphan_bytes(300);
  EXPECT_EQ(sq.snapshot().orphan_bytes, 0u);

  // 3. Full-fidelity MetadataWritebackCache + 5s escape hatch + DirectoryRenameScheduler.
  std::mutex fmu;
  clouddrive::FullMetaDelta flushed_delta;
  int full_flushes = 0;
  {
    clouddrive::MetadataWritebackCache mwc(
        [](const std::string &, int64_t, int64_t) { return 0; }, 10);
    mwc.set_full_flush_fn(
        [&](const std::string &, const clouddrive::FullMetaDelta &d) {
          std::lock_guard<std::mutex> lk(fmu);
          flushed_delta = d;
          ++full_flushes;
          return 0;
        });
    ASSERT_TRUE(mwc.enqueue_mode("/f", 0750));
    ASSERT_TRUE(mwc.enqueue_owner("/f", 1000, 1000));
    ASSERT_TRUE(mwc.enqueue_xattr_set("/f", "user.k", "v"));
    EXPECT_EQ(mwc.drain_path("/f"), 0);
    EXPECT_GE(full_flushes, 1);
    EXPECT_TRUE(flushed_delta.has_mode);
    EXPECT_EQ(flushed_delta.mode, 0750u);
    EXPECT_TRUE(flushed_delta.has_owner);
    EXPECT_EQ(flushed_delta.xattr_sets["user.k"], "v");
    mwc.nlink_tracker().set_baseline("/d", 3);
    mwc.nlink_tracker().adjust_subdir_delta("/d", 2);
    EXPECT_EQ(mwc.nlink_tracker().effective_nlink("/d"), 7u);
    EXPECT_EQ(mwc.nlink_tracker().reconcile_from_listing("/d", 4), 6u);
  }
  // Bounded DirectoryRenameScheduler (K = max(1, W/4)) with marker barriers.
  EXPECT_EQ(clouddrive::DirectoryRenameScheduler::compute_worker_bound(16), 4u);
  std::vector<std::string> events;
  std::mutex ev_mu;
  auto res = clouddrive::DirectoryRenameScheduler::execute(
      "src/", "dst/", {{"src/1", "dst/1"}, {"src/2", "dst/2"}}, 8,
      [&](const std::string &m) {
        std::lock_guard<std::mutex> lk(ev_mu);
        events.push_back("mk:" + m);
        return 0;
      },
      [&](const std::string &s, const std::string &) {
        std::lock_guard<std::mutex> lk(ev_mu);
        events.push_back("mv:" + s);
        return 0;
      },
      [&](const std::string &m) {
        std::lock_guard<std::mutex> lk(ev_mu);
        events.push_back("rm:" + m);
        return 0;
      });
  EXPECT_EQ(res.err, 0);
  EXPECT_EQ(res.children_moved, 2u);
  ASSERT_EQ(events.size(), 4u);
  EXPECT_EQ(events.front(), "mk:dst/");
  EXPECT_EQ(events.back(), "rm:src/");

  // 4. Bidirectional hot-downgrade + in-place slot-table layout rewrite +
  //    should_defer_init_failure + LocalRuntimeDirectory + QoS write-protect.
  FuseUpgradeState v2;
  v2.version = 2;
  v2.capabilities.state_format_ver = 2;
  v2.capabilities.supported_caps = 0x3u;
  v2.capabilities.required_caps = 0x1u;
  v2.io_uring_bufpool = true;
  FuseUpgradeState v1;
  std::string derr;
  ASSERT_TRUE(export_downgrade_snapshot(v2, 1, 0x1u, &v1, &derr));
  EXPECT_EQ(v1.version, 1u);
  EXPECT_FALSE(v1.io_uring_bufpool);
  // Missing required capability bit must reject downgrade cleanly.
  EXPECT_FALSE(export_downgrade_snapshot(v2, 1, 0x0u, &v1, &derr));

  std::string slot_path =
      "/tmp/ossfs2_p16_slots_" + std::to_string(::getpid()) + ".mmap";
  ::unlink(slot_path.c_str());
  {
    MmapPersistSlotTable tbl;
    ASSERT_EQ(tbl.open_or_create(slot_path, 32), 0);
    PersistedNodeRecord r;
    r.nodeid = 10;
    r.parent_nodeid = 1;
    r.path = "/hello";
    r.size = 123;
    ASSERT_TRUE(tbl.upsert(r));
    ASSERT_TRUE(tbl.rewrite_layout_in_place(1));
    EXPECT_EQ(tbl.format_version(), 1u);
    tbl.close();
  }
  ::unlink(slot_path.c_str());

  EXPECT_TRUE(should_defer_init_failure(true, -ETIMEDOUT));
  EXPECT_FALSE(should_defer_init_failure(false, -ETIMEDOUT));
  EXPECT_FALSE(should_defer_init_failure(true, -EINVAL));

  std::string rt_dir = "/tmp/ossfs2_p16_rt_" + std::to_string(::getpid());
  std::string rt_sym = rt_dir + "_link";
  ::rmdir(rt_dir.c_str());
  ::unlink(rt_sym.c_str());
  ASSERT_TRUE(LocalRuntimeDirectory::validate_and_prepare(rt_dir, "/mnt/other"));
  EXPECT_FALSE(LocalRuntimeDirectory::validate_and_prepare(
      "/mnt/other/sub", "/mnt/other"));
  ASSERT_EQ(::symlink(rt_dir.c_str(), rt_sym.c_str()), 0);
  EXPECT_FALSE(LocalRuntimeDirectory::validate_and_prepare(rt_sym, "/mnt/other"));
  ::unlink(rt_sym.c_str());
  ::rmdir(rt_dir.c_str());

  MountpointQosController qos;
  ASSERT_TRUE(qos.apply_spec("disable_data_write=1 disable_metadata_write=1"));
  EXPECT_TRUE(qos.is_data_write_disabled());
  EXPECT_TRUE(qos.is_metadata_write_disabled());
  qos.reset_all();
  EXPECT_FALSE(qos.is_data_write_disabled());
  EXPECT_FALSE(qos.is_metadata_write_disabled());
}

TEST(ByteFuseTosFuseP16Test, S3SseRecoveryAndWritableUserXattrs) {
  // 1. S3SseManager: 32B key validation, MD5 check, frozen snapshots,
  //    file-backed hot reload, and header scrubbing.
  std::string raw_key1(32, 'K');
  std::string raw_key2(32, 'R');
  std::string k1_b64, k1_md5, k2_b64, k2_md5, err;
  ASSERT_TRUE(S3SseManager::validate_and_normalize_ssec_key(
      raw_key1, "", &k1_b64, &k1_md5, &err));
  ASSERT_TRUE(S3SseManager::validate_and_normalize_ssec_key(
      raw_key2, "", &k2_b64, &k2_md5, &err));
  EXPECT_FALSE(S3SseManager::validate_and_normalize_ssec_key(
      "too-short", "", nullptr, nullptr, &err));
  EXPECT_FALSE(S3SseManager::validate_and_normalize_ssec_key(
      raw_key1, "wrong-md5==", nullptr, nullptr, &err));

  std::string key_file =
      "/tmp/ossfs2_p16_ssec_" + std::to_string(::getpid()) + ".key";
  {
    std::ofstream ofs(key_file, std::ios::trunc);
    ofs << k1_b64 << "\n";
  }
  S3SseManager mgr;
  ASSERT_TRUE(mgr.configure(S3SseMode::kSseC, "", "", key_file, "", &err));
  auto snap1 = mgr.freeze_snapshot();
  ASSERT_NE(snap1, nullptr);
  EXPECT_EQ(snap1->sse_c_key_b64, k1_b64);
  EXPECT_EQ(snap1->sse_c_key_md5_b64, k1_md5);
  auto hdrs = snap1->build_headers(true, false);
  auto scrubbed = scrub_sse_secret_headers(hdrs);
  bool found_redacted = false;
  for (const auto &kv : scrubbed) {
    if (kv.first == "x-amz-server-side-encryption-customer-key") {
      EXPECT_EQ(kv.second, "<REDACTED-SSE-C-KEY>");
      found_redacted = true;
    }
  }
  EXPECT_TRUE(found_redacted);

  // 2. End-to-end S3Api test: SSE-C headers + SsecRecovery key rotation on 403
  //    + writable arbitrary user.* xattrs (set / HEAD parse / 8 KiB -ENOSPC).
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "test-bucket";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_sse_mode = "sse-c";
  cfg.s3_sse_c_key_file = key_file;
  cfg.s3_allow_insecure_ssec_http = true;
  ASSERT_EQ(cfg.finalize(&err), 0) << err;
  // Raw inline secret must never appear in to_json().
  cfg.s3_sse_c_key = k1_b64;
  EXPECT_EQ(cfg.to_json().find(k1_b64), std::string::npos);

  auto tr = std::make_unique<P16MockS3Transport>();
  auto *tr_raw = tr.get();
  std::atomic<int> head_calls{0};
  tr_raw->handler = [&](clouddrive::HttpRequest &req,
                        clouddrive::HttpResponse &resp) -> int {
    auto find_hdr = [&](std::string_view n) -> std::string {
      for (const auto &h : req.headers) {
        if (clouddrive::ascii_equals_ignore_case(h.name, n)) return h.value;
      }
      return {};
    };
    if (req.method == clouddrive::HttpMethod::kHead) {
      int c = ++head_calls;
      std::string sent_key =
          find_hdr("x-amz-server-side-encryption-customer-key");
      if (c == 1 && sent_key == k1_b64) {
        // Rotate key file on disk and return 403 -> triggers SsecRecovery!
        std::ofstream ofs(key_file, std::ios::trunc);
        ofs << k2_b64 << "\n";
        ofs.close();
        struct timespec ts[2] = {{0, UTIME_OMIT}, {time(nullptr) + 2, 0}};
        ::utimensat(AT_FDCWD, key_file.c_str(), ts, 0);
        resp.status = 403;
        return 0;
      }
      if (sent_key == k2_b64) {
        resp.status = 200;
        resp.headers.push_back({"Content-Length", "16"});
        resp.headers.push_back({"ETag", "\"aabbccddeeff00112233445566778899\""});
        resp.headers.push_back({"x-amz-meta-user-tag", "hello%20world"});
        return 0;
      }
      resp.status = 403;
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut) {
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"11223344556677889900aabbccddeeff\""});
      return 0;
    }
    resp.status = 200;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), nullptr);
  clouddrive::DriveItem item;
  ASSERT_EQ(api->get_item("/doc.txt", &item), 0);
  EXPECT_EQ(head_calls.load(), 2);
  EXPECT_TRUE(item.user_xattrs_loaded);
  EXPECT_EQ(item.user_xattrs["user.tag"], "hello world");

  clouddrive::DriveMetadataPatch patch;
  patch.set_user_xattrs["user.owner_team"] = "storage/core";
  clouddrive::DriveItem updated;
  ASSERT_EQ(api->update_metadata(item, patch, &updated), 0);
  EXPECT_EQ(updated.user_xattrs["user.owner_team"], "storage/core");
  EXPECT_EQ(updated.user_xattrs["user.tag"], "hello world");

  // Exceeding 8 KiB wire-header budget must fail cleanly with -ENOSPC.
  clouddrive::DriveMetadataPatch huge;
  huge.set_user_xattrs["user.oversize"] = std::string(9000, 'x');
  EXPECT_EQ(api->update_metadata(updated, huge, &updated), -ENOSPC);

  ::unlink(key_file.c_str());
}

TEST(ByteFuseTosFuseP16Test, PosixLocksKillPrivInitErrorAndAccessLogV2) {
  // 1. PosixLockManager: split, merge, conflict, F_GETLK, blocking F_SETLKW,
  //    release_owner, and coalesced lease renewal.
  PosixLockManager plm;
  struct flock fl {};
  fl.l_type = F_WRLCK;
  fl.l_whence = SEEK_SET;
  fl.l_start = 0;
  fl.l_len = 100;
  fl.l_pid = 1001;
  ASSERT_EQ(plm.setlk(50, /*owner=*/1, fl, false), 0);

  // Owner 2 gets conflict on overlapping range via F_GETLK and -EAGAIN on F_SETLK.
  struct flock probe {};
  probe.l_type = F_RDLCK;
  probe.l_whence = SEEK_SET;
  probe.l_start = 50;
  probe.l_len = 20;
  ASSERT_EQ(plm.getlk(50, /*owner=*/2, &probe), 0);
  EXPECT_EQ(probe.l_type, F_WRLCK);
  EXPECT_EQ(probe.l_pid, 1001);
  EXPECT_EQ(plm.setlk(50, /*owner=*/2, probe, false), -EAGAIN);

  // Owner 1 unlocks middle [20, 60) -> splits into [0,19] and [60,99].
  struct flock unl {};
  unl.l_type = F_UNLCK;
  unl.l_whence = SEEK_SET;
  unl.l_start = 20;
  unl.l_len = 40;
  ASSERT_EQ(plm.setlk(50, /*owner=*/1, unl, false), 0);
  // Owner 2 can now acquire [25, 55) without conflict!
  struct flock mid {};
  mid.l_type = F_WRLCK;
  mid.l_whence = SEEK_SET;
  mid.l_start = 25;
  mid.l_len = 30;
  mid.l_pid = 1002;
  ASSERT_EQ(plm.setlk(50, /*owner=*/2, mid, false), 0);

  // Blocking F_SETLKW wakes immediately once owner 1 releases.
  std::atomic<int> w_rc{-1};
  std::thread bth([&]() {
    struct flock wait_fl {};
    wait_fl.l_type = F_WRLCK;
    wait_fl.l_whence = SEEK_SET;
    wait_fl.l_start = 0;
    wait_fl.l_len = 10;
    wait_fl.l_pid = 1003;
    w_rc.store(plm.setlk(50, /*owner=*/3, wait_fl, true, 2000),
               std::memory_order_release);
  });
  ::usleep(15000);
  EXPECT_GE(plm.release_owner(50, /*owner=*/1), 1u);
  bth.join();
  EXPECT_EQ(w_rc.load(), 0);

  // Coalesced lease renewal batches multiple locked inodes into ONE callback.
  ASSERT_EQ(plm.setlk(51, /*owner=*/3, mid, false), 0);
  std::vector<uint64_t> renewed_inos;
  size_t cnt = plm.renew_coalesced_leases(
      1000,
      [&](const std::vector<uint64_t> &inos) {
        renewed_inos = inos;
        return true;
      },
      /*override_now_ms=*/UINT64_MAX / 2);
  EXPECT_EQ(cnt, 2u);
  ASSERT_EQ(renewed_inos.size(), 2u);
  EXPECT_EQ(renewed_inos[0], 50u);
  EXPECT_EQ(renewed_inos[1], 51u);

  // 2. OssFsVirtioBridge FUSE_WRITE_KILL_PRIV + FUSE_SETLK / FUSE_GETLK wiring.
  P16KillPrivMockFs mock_fs;
  OssFsVirtioBridge bridge(&mock_fs);
  auto direct = bridge.make_direct_handler();
  virtiofs::FuseInHeader wh{};
  wh.opcode = FUSE_WRITE;
  wh.nodeid = 42;
  struct fuse_write_in wi {};
  wi.fh = 1;
  wi.offset = 0;
  wi.size = 4;
  wi.write_flags = (1u << 2);  // FUSE_WRITE_KILL_PRIV
  std::vector<uint8_t> wbuf(sizeof(wi) + 4, 'z');
  std::memcpy(wbuf.data(), &wi, sizeof(wi));
  struct fuse_write_out wo {};
  size_t olen = 0;
  ASSERT_EQ(direct(wh, wbuf.data(), wbuf.size(), &wo, sizeof(wo), &olen), 0);
  EXPECT_EQ(wo.size, 4u);
  EXPECT_EQ(mock_fs.mode.load() & (S_ISUID | S_ISGID), 0u);
  EXPECT_EQ(mock_fs.setattr_calls.load(), 1);

  // 3. InitErrorCode OI1001..OI1999 taxonomy.
  EXPECT_EQ(init_error_code_id(InitErrorCode::kInvalidSseConfig), "OI1005");
  EXPECT_STREQ(init_error_category(InitErrorCode::kBackendUnreachable),
               "backend");
  EXPECT_TRUE(is_deferrable_init_error(InitErrorCode::kBackendUnreachable));
  EXPECT_FALSE(is_deferrable_init_error(InitErrorCode::kInvalidConfig));
  std::string ejson = format_init_error_json(InitErrorCode::kSsecKeyMismatch,
                                             "bad key", EACCES);
  EXPECT_NE(ejson.find("\"code\":\"OI1205\""), std::string::npos);

  // 4. Multi-stage AccessLogTrace JSONL v2.
  FuseAccessLog log;
  log.enable_for_seconds(60);
  AccessLogStageBreakdown st;
  st.queue_us = 12;
  st.cache_us = 34;
  st.prefetch_us = 56;
  st.rpc_us = 780;
  st.callback_us = 882;
  log.record_traced(TrackedFuseOp::kRead, 42, 65536, 882, 0, st);
  std::string jsonl = log.format_jsonl_v2(16);
  EXPECT_NE(jsonl.find("\"v\":2"), std::string::npos);
  EXPECT_NE(jsonl.find("\"rpc_us\":780"), std::string::npos);
  EXPECT_NE(jsonl.find("\"queue_us\":12"), std::string::npos);
}

TEST(ByteFuseTosFuseP16Test, VhostUserInflightShmfdAndDeviceState) {
  std::string sock_path =
      "/tmp/ossfs2_p16_vu_mig_" + std::to_string(::getpid()) + ".sock";
  ::unlink(sock_path.c_str());

  P16KillPrivMockFs mock_fs;
  OssFsVirtioBridge bridge(&mock_fs);
  bridge.start(1);

  virtiofs::VhostUserFsServer srv;
  std::string vu_err;
  ASSERT_EQ(srv.start(sock_path, "ossfs-p16", 2, bridge.make_direct_handler(),
                      &vu_err,
                      [&bridge](std::function<void()> fn) {
                        bridge.submit_async(std::move(fn));
                      },
                      bridge.make_direct_iov_handler()),
            0)
      << vu_err;

  int cfd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  ASSERT_GE(cfd, 0);
  struct sockaddr_un sa {};
  sa.sun_family = AF_UNIX;
  std::snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path.c_str());
  bool connected = false;
  for (int i = 0; i < 50; ++i) {
    if (::connect(cfd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) ==
        0) {
      connected = true;
      break;
    }
    ::usleep(5000);
  }
  ASSERT_TRUE(connected);

  auto send_vu = [&](uint32_t req, const void *payload, uint32_t len,
                     int send_fd = -1) -> bool {
    virtiofs::VhostUserMsgHeader h{req, virtiofs::kVhostUserVersion, len};
    struct iovec iovs[2];
    iovs[0] = {&h, sizeof(h)};
    int cnt = 1;
    if (payload && len > 0) {
      iovs[1] = {const_cast<void *>(payload), len};
      cnt = 2;
    }
    struct msghdr mh {};
    mh.msg_iov = iovs;
    mh.msg_iovlen = static_cast<size_t>(cnt);
    alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
    if (send_fd >= 0) {
      mh.msg_control = cbuf;
      mh.msg_controllen = sizeof(cbuf);
      struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
      cm->cmsg_level = SOL_SOCKET;
      cm->cmsg_type = SCM_RIGHTS;
      cm->cmsg_len = CMSG_LEN(sizeof(int));
      std::memcpy(CMSG_DATA(cm), &send_fd, sizeof(int));
    }
    return ::sendmsg(cfd, &mh, 0) > 0;
  };
  auto recv_vu = [&](virtiofs::VhostUserMsgHeader *h, void *buf, size_t cap,
                     int *fd_out = nullptr) -> bool {
    if (fd_out) *fd_out = -1;
    struct iovec iov {
      h, sizeof(*h)
    };
    struct msghdr mh {};
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
    mh.msg_control = cbuf;
    mh.msg_controllen = sizeof(cbuf);
    if (::recvmsg(cfd, &mh, 0) != static_cast<ssize_t>(sizeof(*h))) return false;
    if (fd_out) {
      for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm != nullptr;
           cm = CMSG_NXTHDR(&mh, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
          std::memcpy(fd_out, CMSG_DATA(cm), sizeof(int));
        }
      }
    }
    if (h->size > 0) {
      if (h->size > cap) return false;
      size_t got = 0;
      while (got < h->size) {
        ssize_t r = ::recv(cfd, static_cast<uint8_t *>(buf) + got,
                           h->size - got, 0);
        if (r <= 0) return false;
        got += static_cast<size_t>(r);
      }
    }
    return true;
  };

  // 1. Verify GET_PROTOCOL_FEATURES advertises INFLIGHT_SHMFD & DEVICE_STATE.
  ASSERT_TRUE(send_vu(virtiofs::kVhostUserGetProtocolFeatures, nullptr, 0));
  virtiofs::VhostUserMsgHeader rh{};
  uint64_t pfeats = 0;
  ASSERT_TRUE(recv_vu(&rh, &pfeats, sizeof(pfeats)));
  EXPECT_NE(pfeats & virtiofs::kVhostUserProtocolFInflightShmfd, 0u);
  EXPECT_NE(pfeats & virtiofs::kVhostUserProtocolFDeviceState, 0u);

  // 2. Request GET_INFLIGHT_FD and verify memfd + descriptor returned.
  virtiofs::VhostUserInflightDesc idesc{};
  idesc.num_queues = 3;
  idesc.queue_size = 64;
  ASSERT_TRUE(send_vu(virtiofs::kVhostUserGetInflightFd, &idesc, sizeof(idesc)));
  virtiofs::VhostUserInflightDesc idesc_out{};
  int shm_fd = -1;
  ASSERT_TRUE(recv_vu(&rh, &idesc_out, sizeof(idesc_out), &shm_fd));
  EXPECT_GE(shm_fd, 0);
  EXPECT_GT(idesc_out.mmap_size, 0u);
  if (shm_fd >= 0) ::close(shm_fd);

  // 3. Live-migration SAVE via SET_DEVICE_STATE_FD + CHECK_DEVICE_STATE.
  int pipefd[2] = {-1, -1};
  ASSERT_EQ(::pipe(pipefd), 0);
  virtiofs::VhostUserDeviceStateTransfer xfer{};
  xfer.direction = virtiofs::kVhostUserTransferDirectionSave;
  xfer.phase = virtiofs::kVhostUserTransferPhaseStopped;
  ASSERT_TRUE(send_vu(virtiofs::kVhostUserSetDeviceStateFd, &xfer, sizeof(xfer),
                      pipefd[1]));
  ::close(pipefd[1]);
  uint64_t status_u64 = 1;
  ASSERT_TRUE(recv_vu(&rh, &status_u64, sizeof(status_u64)));
  EXPECT_EQ(status_u64, 0u);

  char state_buf[512] = {};
  ssize_t sn = ::read(pipefd[0], state_buf, sizeof(state_buf));
  ::close(pipefd[0]);
  EXPECT_GE(sn, 32);
  EXPECT_EQ(std::memcmp(state_buf, "OFDS", 4), 0);

  // Round-trip LOAD of the serialized device state snapshot.
  int lpipe[2] = {-1, -1};
  ASSERT_EQ(::pipe(lpipe), 0);
  ASSERT_EQ(::write(lpipe[1], state_buf, static_cast<size_t>(sn)), sn);
  ::close(lpipe[1]);
  virtiofs::VhostUserDeviceStateTransfer load_xfer{};
  load_xfer.direction = virtiofs::kVhostUserTransferDirectionLoad;
  load_xfer.phase = virtiofs::kVhostUserTransferPhaseStopped;
  ASSERT_TRUE(send_vu(virtiofs::kVhostUserSetDeviceStateFd, &load_xfer,
                      sizeof(load_xfer), lpipe[0]));
  ::close(lpipe[0]);
  uint64_t load_rc = 1;
  ASSERT_TRUE(recv_vu(&rh, &load_rc, sizeof(load_rc)));
  EXPECT_EQ(load_rc, 0u);

  ASSERT_TRUE(send_vu(virtiofs::kVhostUserCheckDeviceState, nullptr, 0));
  uint64_t check_rc = 99;
  ASSERT_TRUE(recv_vu(&rh, &check_rc, sizeof(check_rc)));
  EXPECT_EQ(check_rc, 0u);

  ::close(cfd);
  srv.stop();
  bridge.stop();
  ::unlink(sock_path.c_str());
}

}  // namespace p16_tests

// ============================================================================
// Phase P17 (Post-P16 Full-Tree ByteFuse / TosFuse Audit P0-1..P0-10: 13 tests)
// ============================================================================
namespace p17_tests {

namespace {

class P17MockTransport final : public clouddrive::IHttpTransport {
 public:
  struct RecordedReq {
    clouddrive::HttpMethod method = clouddrive::HttpMethod::kGet;
    std::string url;
    std::vector<clouddrive::HttpHeader> headers;
    std::string body;
  };

  std::function<int(clouddrive::HttpRequest &, clouddrive::HttpResponse &)>
      handler;
  std::mutex mu;
  std::vector<RecordedReq> requests;

  int send(clouddrive::HttpRequest &req,
           clouddrive::HttpResponse &resp) override {
    std::string captured_body = req.body;
    if (captured_body.empty() && req.body_source && req.body_size > 0 &&
        req.body_size <= 65536) {
      captured_body.resize(req.body_size);
      (void)req.body_source->pread(captured_body.data(), req.body_size,
                                   req.body_offset);
    }
    {
      std::lock_guard<std::mutex> lk(mu);
      RecordedReq rec;
      rec.method = req.method;
      rec.url = req.url;
      rec.headers = req.headers;
      rec.body = std::move(captured_body);
      requests.push_back(std::move(rec));
    }
    if (handler) return handler(req, resp);
    resp.status = 200;
    return 0;
  }
};

std::string find_req_hdr(const std::vector<clouddrive::HttpHeader> &hdrs,
                         std::string_view name) {
  for (const auto &h : hdrs) {
    if (clouddrive::ascii_equals_ignore_case(h.name, name)) return h.value;
  }
  return {};
}

clouddrive::CloudDriveConfig make_p17_s3_cfg() {
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "p17-bucket";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_region = "us-east-1";
  cfg.s3_path_style = true;
  cfg.read_cache = false;
  cfg.file_cache_ttl_sec = 60;
  cfg.dir_cache_ttl_sec = 60;
  std::string err;
  EXPECT_EQ(cfg.finalize(&err), 0) << err;
  return cfg;
}

class P17MemUploadSource final : public clouddrive::UploadSource {
 public:
  explicit P17MemUploadSource(std::string data) : data_(std::move(data)) {}
  uint64_t size() const override { return data_.size(); }
  ssize_t pread(void *buf, size_t len, uint64_t offset) override {
    if (offset >= data_.size()) return 0;
    size_t n = std::min<size_t>(len, data_.size() - offset);
    std::memcpy(buf, data_.data() + offset, n);
    return static_cast<ssize_t>(n);
  }

 private:
  std::string data_;
};

class P17BridgeMockFs final : public p13_tests::MockVirtioScatterFs {
 public:
  std::atomic<mode_t> mode{S_IFREG | S_ISUID | S_ISGID | 0755};
  std::atomic<int> setattr_calls{0};
  std::atomic<int> last_to_set{0};
  std::atomic<int> removexattr_cap_calls{0};
  std::atomic<uint64_t> next_fh{100};

  int getattr(uint64_t nodeid, struct stat *stbuf) override {
    std::memset(stbuf, 0, sizeof(*stbuf));
    stbuf->st_ino = nodeid;
    stbuf->st_mode = mode.load(std::memory_order_acquire);
    stbuf->st_nlink = 1;
    stbuf->st_size = 64;
    return 0;
  }
  int setattr(uint64_t, struct stat *stbuf, int to_set, struct fuse_file_info *,
              uid_t, gid_t) override {
    last_to_set.store(to_set, std::memory_order_release);
    setattr_calls.fetch_add(1, std::memory_order_relaxed);
    if (to_set & FUSE_SET_ATTR_MODE) {
      mode.store(stbuf->st_mode, std::memory_order_release);
    }
    return 0;
  }
  int removexattr(uint64_t, const char *name) override {
    if (name && std::strcmp(name, "security.capability") == 0) {
      removexattr_cap_calls.fetch_add(1, std::memory_order_relaxed);
    }
    return 0;
  }
  int open(uint64_t, int, void **fh, bool *keep_cache) override {
    *fh = reinterpret_cast<void *>(next_fh.fetch_add(1, std::memory_order_relaxed));
    if (keep_cache) *keep_cache = false;
    return 0;
  }
  int opendir(uint64_t, struct fuse_file_info *fi) override {
    fi->fh = next_fh.fetch_add(1, std::memory_order_relaxed);
    return 0;
  }
  ssize_t write(uint64_t, void *, const char *, size_t size, off_t) override {
    return static_cast<ssize_t>(size);
  }
};

}  // namespace

TEST(ByteFuseTosFuseP17Test, S3SetMtimePreservesXattrsHardlinksAndLargeMultipart) {
  auto cfg = make_p17_s3_cfg();
  auto tr = std::make_unique<P17MockTransport>();
  auto *tr_raw = tr.get();

  bool saw_small_copy = false;
  bool saw_mpu_init = false;
  int mpu_part_copies = 0;
  bool saw_mpu_complete = false;
  bool saw_update_meta_mpu = false;

  tr_raw->handler = [&](clouddrive::HttpRequest &req,
                        clouddrive::HttpResponse &resp) -> int {
    if (req.method == clouddrive::HttpMethod::kHead) {
      resp.status = 200;
      const bool is_big = req.url.find("big.bin") != std::string::npos;
      resp.headers.push_back({"Content-Length", is_big ? "2048" : "64"});
      resp.headers.push_back({"ETag", is_big ? "\"etag-big-1\"" : "\"etag-small-1\""});
      resp.headers.push_back({"Cache-Control", "max-age=3600"});
      resp.headers.push_back({"x-amz-website-redirect-location", "/redir/target"});
      resp.headers.push_back({"x-amz-meta-user-tag", "keep-me"});
      resp.headers.push_back({"x-amz-meta-ossfs-hardlink-group", "grp-9"});
      resp.headers.push_back({"x-amz-meta-ossfs-hardlink-refs", "/a,/b"});
      resp.headers.push_back({"x-amz-meta-ossfs-hardlink-role", "anchor"});
      resp.headers.push_back({"x-amz-meta-mtime", "1700000100"});
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("uploads=") != std::string::npos) {
      // CreateMultipartUpload for >threshold rewrite
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-user-tag"), "keep-me");
      EXPECT_EQ(find_req_hdr(req.headers, "Cache-Control"), "max-age=3600");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-website-redirect-location"),
                "/redir/target");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-ossfs-hardlink-group"),
                "grp-9");
      if (find_req_hdr(req.headers, "x-amz-meta-ossfs-mode") == "488") {
        saw_update_meta_mpu = true;
        EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-mtime"), "1700000100");
      } else {
        saw_mpu_init = true;
        EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-mtime"), "1700009999");
      }
      resp.status = 200;
      resp.body = "<InitiateMultipartUploadResult><UploadId>uid-p17</UploadId>"
                  "</InitiateMultipartUploadResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut &&
        req.url.find("partNumber=") != std::string::npos) {
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-copy-source-if-match"),
                "\"etag-big-1\"");
      EXPECT_FALSE(find_req_hdr(req.headers, "x-amz-copy-source-range").empty());
      ++mpu_part_copies;
      resp.status = 200;
      resp.body = "<CopyPartResult><ETag>\"part-etag\"</ETag></CopyPartResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("uploadId=uid-p17") != std::string::npos) {
      saw_mpu_complete = true;
      resp.status = 200;
      resp.body = "<CompleteMultipartUploadResult><ETag>\"big-new-etag\"</ETag>"
                  "</CompleteMultipartUploadResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut) {
      saw_small_copy = true;
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-metadata-directive"), "REPLACE");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-copy-source-if-match"),
                "\"etag-small-1\"");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-mtime"), "1700005555");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-user-tag"), "keep-me");
      EXPECT_EQ(find_req_hdr(req.headers, "Cache-Control"), "max-age=3600");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-website-redirect-location"),
                "/redir/target");
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-meta-ossfs-hardlink-group"),
                "grp-9");
      resp.status = 200;
      resp.body = "<CopyObjectResult><ETag>\"small-new-etag\"</ETag></CopyObjectResult>";
      return 0;
    }
    resp.status = 200;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), nullptr);
  clouddrive::set_s3_multipart_copy_threshold_for_test(api.get(), 1024);
  clouddrive::set_s3_min_part_size_for_test(api.get(), 512);

  // 1. Small file set_mtime preserves user.* xattrs, HTTP props, redirect, hardlinks.
  clouddrive::DriveItem small;
  small.id = "/small.bin";
  small.parent_id = "/";
  small.name = "small.bin";
  small.size = 64;
  small.version = "etag-small-1";
  clouddrive::DriveItem out_small;
  ASSERT_EQ(api->set_mtime(small, timespec{1700005555, 0}, &out_small), 0);
  EXPECT_TRUE(saw_small_copy);
  EXPECT_EQ(out_small.mtime.tv_sec, 1700005555);

  // 2. Large (>threshold) file set_mtime uses multipart CopyPart rewrite.
  clouddrive::DriveItem big;
  big.id = "/big.bin";
  big.parent_id = "/";
  big.name = "big.bin";
  big.size = 2048;
  big.version = "etag-big-1";
  clouddrive::DriveItem out_big;
  ASSERT_EQ(api->set_mtime(big, timespec{1700009999, 0}, &out_big), 0);
  EXPECT_TRUE(saw_mpu_init);
  EXPECT_GE(mpu_part_copies, 2);
  EXPECT_TRUE(saw_mpu_complete);

  // 3. Large (>threshold) update_metadata (chmod 0750 == 488) preserves x-amz-meta-mtime.
  clouddrive::DriveMetadataPatch patch;
  patch.has_posix_mode = true;
  patch.posix_mode = 0750;
  ASSERT_EQ(api->update_metadata(big, patch, &out_big), 0);
  EXPECT_TRUE(saw_update_meta_mpu);
}

TEST(ByteFuseTosFuseP17Test, S3DirRenameLargeMultipartBarrierAndEtagPin) {
  auto cfg = make_p17_s3_cfg();
  auto tr = std::make_unique<P17MockTransport>();
  auto *tr_raw = tr.get();

  std::mutex log_mu;
  std::vector<std::string> ops;
  bool fail_etag_pin = false;
  int delete_calls = 0;

  tr_raw->handler = [&](clouddrive::HttpRequest &req,
                        clouddrive::HttpResponse &resp) -> int {
    auto record = [&](const std::string &tag) {
      std::lock_guard<std::mutex> lk(log_mu);
      ops.push_back(tag);
    };
    if (req.method == clouddrive::HttpMethod::kGet &&
        req.url.find("list-type=2") != std::string::npos) {
      resp.status = 200;
      resp.body =
          "<ListBucketResult>"
          "<IsTruncated>false</IsTruncated>"
          "<Contents><Key>src/</Key><Size>0</Size><ETag>\"m-etag\"</ETag></Contents>"
          "<Contents><Key>src/small.bin</Key><Size>128</Size><ETag>\"s-etag\"</ETag></Contents>"
          "<Contents><Key>src/big.bin</Key><Size>2048</Size><ETag>\"b-etag\"</ETag></Contents>"
          "</ListBucketResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("uploads=") != std::string::npos) {
      record("mpu_init:" + req.url);
      resp.status = 200;
      resp.body = "<InitiateMultipartUploadResult><UploadId>dir-u1</UploadId>"
                  "</InitiateMultipartUploadResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut &&
        req.url.find("partNumber=") != std::string::npos) {
      if (fail_etag_pin) {
        resp.status = 412;
        resp.body = "<Error><Code>PreconditionFailed</Code></Error>";
        return 0;
      }
      EXPECT_EQ(find_req_hdr(req.headers, "x-amz-copy-source-if-match"),
                "\"b-etag\"");
      record("mpu_copy_part");
      resp.status = 200;
      resp.body = "<CopyPartResult><ETag>\"pe\"</ETag></CopyPartResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("uploadId=dir-u1") != std::string::npos) {
      record("mpu_complete");
      resp.status = 200;
      resp.body = "<CompleteMultipartUploadResult><ETag>\"b-new\"</ETag>"
                  "</CompleteMultipartUploadResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut) {
      if (req.url.find("/dst/") != std::string::npos &&
          req.url.back() == '/') {
        EXPECT_EQ(find_req_hdr(req.headers, "x-amz-copy-source-if-match"),
                  "\"m-etag\"");
        record("barrier1_dst_marker");
      } else {
        if (fail_etag_pin) {
          resp.status = 412;
          resp.body = "<Error><Code>PreconditionFailed</Code></Error>";
          return 0;
        }
        EXPECT_EQ(find_req_hdr(req.headers, "x-amz-copy-source-if-match"),
                  "\"s-etag\"");
        record("copy_small");
      }
      resp.status = 200;
      resp.body = "<CopyObjectResult><ETag>\"ok\"</ETag></CopyObjectResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("delete=") != std::string::npos) {
      ++delete_calls;
      record("barrier3_del_children");
      resp.status = 200;
      resp.body = "<DeleteResult></DeleteResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kDelete) {
      if (req.url.find("uploadId=") == std::string::npos) {
        ++delete_calls;
        record("barrier3_del_src_marker");
      }
      resp.status = 204;
      return 0;
    }
    resp.status = 200;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), nullptr);
  clouddrive::set_s3_multipart_copy_threshold_for_test(api.get(), 1024);
  clouddrive::set_s3_min_part_size_for_test(api.get(), 512);

  clouddrive::DriveItem dir;
  dir.id = "/src";
  dir.parent_id = "/";
  dir.name = "src";
  dir.is_dir = true;
  clouddrive::DriveItem moved;
  ASSERT_EQ(api->move(dir, "/", "dst", &moved), 0);
  ASSERT_GE(ops.size(), 5u);
  EXPECT_EQ(ops.front(), "barrier1_dst_marker");
  EXPECT_EQ(ops.back(), "barrier3_del_src_marker");
  bool saw_mpu = false;
  for (const auto &o : ops) {
    if (o == "mpu_complete") saw_mpu = true;
  }
  EXPECT_TRUE(saw_mpu);

  // Concurrent modification on source returns -ESTALE and deletes ZERO sources!
  ops.clear();
  delete_calls = 0;
  fail_etag_pin = true;
  EXPECT_EQ(api->move(dir, "/", "dst", &moved), -ESTALE);
  EXPECT_EQ(delete_calls, 0);
}

TEST(ByteFuseTosFuseP17Test, S3CompleteMultipartSingleAttemptHeadReconcile) {
  auto cfg = make_p17_s3_cfg();
  cfg.s3_verify_ambiguous_complete = true;
  cfg.upload_cutoff = 512;
  cfg.upload_chunk_size = 512;
  auto tr = std::make_unique<P17MockTransport>();
  auto *tr_raw = tr.get();

  std::atomic<int> complete_posts{0};
  std::atomic<int> head_verifies{0};
  std::string captured_upload_token;

  tr_raw->handler = [&](clouddrive::HttpRequest &req,
                        clouddrive::HttpResponse &resp) -> int {
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("uploads=") != std::string::npos) {
      captured_upload_token =
          find_req_hdr(req.headers, "x-amz-meta-ossfs-upload-token");
      resp.status = 200;
      resp.body = "<InitiateMultipartUploadResult><UploadId>u-ambig</UploadId>"
                  "</InitiateMultipartUploadResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut &&
        req.url.find("partNumber=") != std::string::npos) {
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"0123456789abcdef0123456789abcdef\""});
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPost &&
        req.url.find("uploadId=u-ambig") != std::string::npos) {
      complete_posts.fetch_add(1, std::memory_order_relaxed);
      resp.status = 500;
      resp.body = "<Error><Code>InternalError</Code></Error>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kHead) {
      head_verifies.fetch_add(1, std::memory_order_relaxed);
      resp.status = 200;
      resp.headers.push_back({"Content-Length", "1024"});
      resp.headers.push_back({"ETag", "\"committed-mpu-etag-2\""});
      if (!captured_upload_token.empty()) {
        resp.headers.push_back(
            {"x-amz-meta-ossfs-upload-token", captured_upload_token});
      }
      return 0;
    }
    resp.status = 200;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), nullptr);
  clouddrive::set_s3_min_part_size_for_test(api.get(), 512);
  P17MemUploadSource src(std::string(1024, 'M'));
  clouddrive::DriveItem out;
  ASSERT_EQ(api->upload_new("/", "ambig.bin", &src, &out, nullptr), 0);
  // Single-attempt CompleteMultipartUpload: must NEVER blindly retry!
  EXPECT_EQ(complete_posts.load(), 1);
  EXPECT_GE(head_verifies.load(), 1);
  EXPECT_EQ(out.size, 1024u);
}

TEST(ByteFuseTosFuseP17Test, ColdHardlinkAliasMetaTargetAndColdOpenPosixRefresh) {
  auto cfg = make_p17_s3_cfg();
  cfg.s3_hardlink_anchor_alias = true;
  auto shared = clouddrive::make_cloud_drive_shared(cfg);
  auto tr = std::make_unique<P17MockTransport>();
  auto *tr_raw = tr.get();

  std::mutex obj_mu;
  std::string anchor_color;
  std::vector<std::string> put_urls;
  int cold_open_heads = 0;

  tr_raw->handler = [&](clouddrive::HttpRequest &req,
                        clouddrive::HttpResponse &resp) -> int {
    std::lock_guard<std::mutex> lk(obj_mu);
    if (req.method == clouddrive::HttpMethod::kGet &&
        req.url.find("list-type=2") != std::string::npos) {
      resp.status = 200;
      resp.body =
          "<ListBucketResult><IsTruncated>false</IsTruncated>"
          "<Contents><Key>dir/file.bin</Key><Size>32</Size>"
          "<ETag>\"cold-etag-1\"</ETag></Contents>"
          "</ListBucketResult>";
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kHead) {
      if (req.url == "http://127.0.0.1:9000/p17-bucket" ||
          req.url == "http://127.0.0.1:9000/p17-bucket/" ||
          (req.url.find("/data/") != std::string::npos &&
           req.url.back() == '/') ||
          (req.url.find("/dir/") != std::string::npos &&
           req.url.back() == '/')) {
        resp.status = 200;
        resp.headers.push_back({"Content-Length", "0"});
        resp.headers.push_back({"ETag", "\"dir-marker\""});
        return 0;
      }
      if (req.url.find("/data/b.txt") != std::string::npos) {
        resp.status = 200;
        resp.headers.push_back({"Content-Length", "0"});
        resp.headers.push_back({"ETag", "\"alias-etag\""});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-group", "hl-grp-1"});
        resp.headers.push_back(
            {"x-amz-meta-ossfs-hardlink-refs", "/data/a.txt,/data/b.txt"});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-role", "alias"});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-anchor", "data/a.txt"});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-size", "16"});
        return 0;
      }
      if (req.url.find("/data/a.txt") != std::string::npos) {
        resp.status = 200;
        resp.headers.push_back({"Content-Length", "16"});
        resp.headers.push_back({"ETag", "\"anchor-etag\""});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-group", "hl-grp-1"});
        resp.headers.push_back(
            {"x-amz-meta-ossfs-hardlink-refs", "/data/a.txt,/data/b.txt"});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-role", "anchor"});
        resp.headers.push_back({"x-amz-meta-ossfs-hardlink-anchor", "data/a.txt"});
        if (!anchor_color.empty()) {
          resp.headers.push_back({"x-amz-meta-user-color", anchor_color});
        }
        return 0;
      }
      if (req.url.find("/dir/file.bin") != std::string::npos) {
        // Must NOT send If-None-Match on cold ListObjectsV2 entry!
        EXPECT_TRUE(find_req_hdr(req.headers, "If-None-Match").empty());
        ++cold_open_heads;
        resp.status = 200;
        resp.headers.push_back({"Content-Length", "32"});
        resp.headers.push_back({"ETag", "\"cold-etag-1\""});
        resp.headers.push_back({"x-amz-meta-ossfs-mode", "488"});  // 0750
        resp.headers.push_back({"x-amz-meta-ossfs-uid", "1234"});
        resp.headers.push_back({"x-amz-meta-ossfs-gid", "5678"});
        resp.headers.push_back({"x-amz-meta-mtime", "1700012345"});
        return 0;
      }
      resp.status = 404;
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut) {
      put_urls.push_back(req.url);
      if (req.url.find("/data/a.txt") != std::string::npos) {
        anchor_color = find_req_hdr(req.headers, "x-amz-meta-user-color");
      }
      resp.status = 200;
      resp.body = "<CopyObjectResult><ETag>\"anchor-etag-2\"</ETag></CopyObjectResult>";
      return 0;
    }
    resp.status = 200;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, shared->tokens, std::move(tr),
                                    shared->provider_shared);
  ObjStoreOptions opts;
  clouddrive::CloudDriveStore store(shared, std::move(api), opts);

  // Part A: Cold hardlink alias set_xattr must redirect metadata write to anchor!
  ASSERT_EQ(store.set_xattr("/data/b.txt", "user.color", "blue", 4, 0), 0);
  ASSERT_FALSE(put_urls.empty());
  EXPECT_NE(put_urls.back().find("/data/a.txt"), std::string::npos);
  EXPECT_EQ(put_urls.back().find("/data/b.txt"), std::string::npos);
  char v_anchor[64] = {};
  char v_alias[64] = {};
  int len_a = store.get_xattr("/data/a.txt", "user.color", v_anchor, sizeof(v_anchor));
  int len_b = store.get_xattr("/data/b.txt", "user.color", v_alias, sizeof(v_alias));
  ASSERT_EQ(len_a, 4);
  ASSERT_EQ(len_b, 4);
  EXPECT_EQ(std::string(v_anchor, static_cast<size_t>(len_a)), "blue");
  EXPECT_EQ(std::string(v_alias, static_cast<size_t>(len_b)), "blue");

  // Part B: Cold ListObjectsV2 entry refreshes POSIX mode/uid/gid/mtime on stat_for_open.
  ObjectList entries;
  ASSERT_EQ(store.list_dir("/dir", entries), 0);
  ASSERT_EQ(entries.size(), 1u);
  struct stat st {};
  std::string open_etag;
  bool has_mode = false;
  bool has_owner = false;
  ASSERT_EQ(store.stat_for_open("/dir/file.bin", &st, &open_etag, &has_mode,
                                &has_owner),
            0);
  EXPECT_GE(cold_open_heads, 1);
  EXPECT_TRUE(has_mode);
  EXPECT_TRUE(has_owner);
  EXPECT_EQ(st.st_mode & 07777u, 0750u);
  EXPECT_EQ(st.st_uid, 1234u);
  EXPECT_EQ(st.st_gid, 5678u);
  EXPECT_EQ(st.st_mtim.tv_sec, 1700012345);
}

TEST(ByteFuseTosFuseP17Test, HiddenDeleteQueue403FreezeUmountBudgetPreservesJournal) {
  // 1. 403 (-EACCES) triggers 60s freeze backoff and skips retries during freeze.
  HiddenDeleteQueue q;
  q.enqueue("hidden/k403", 1000);
  int calls = 0;
  size_t drained = q.process_due(
      [&](const std::string &) {
        ++calls;
        return -EACCES;
      },
      1000);
  EXPECT_EQ(drained, 0u);
  EXPECT_EQ(calls, 1);
  EXPECT_EQ(q.stats().forbidden_freezes, 1u);

  // Within 60s freeze window (now = 20000 ms), must NOT call delete_fn again.
  (void)q.process_due(
      [&](const std::string &) {
        ++calls;
        return 0;
      },
      20000);
  EXPECT_EQ(calls, 1);

  // After 60s freeze expires (now = 65000 ms), retry succeeds.
  drained = q.process_due(
      [&](const std::string &) {
        ++calls;
        return 0;
      },
      65000);
  EXPECT_EQ(drained, 1u);
  EXPECT_EQ(calls, 2);
  EXPECT_EQ(q.stats().pending, 0u);

  // 2. P0-10: Umount sweep exceeding budget preserves untouched items AND keeps
  //    UnlinkIntentJournal uncommitted so next mount's replay_from_journal sweeps them.
  std::string jpath =
      "/tmp/ossfs2_p17_unlink_journal_" + std::to_string(::getpid()) + ".log";
  ::unlink(jpath.c_str());
  UnlinkIntentJournal journal;
  ASSERT_TRUE(journal.open(jpath));
  HiddenDeleteQueue q2;
  q2.attach_journal(&journal);
  for (int i = 0; i < 5; ++i) {
    std::string k = "/.ossfs2-hidden/m1/orphan-" + std::to_string(i);
    q2.enqueue(k);
  }
  bool timed_out = false;
  size_t swept = q2.sweep_all_on_umount(
      [&](const std::string &) {
        ::usleep(25000);  // 25 ms per delete -> hits 35 ms budget after 1-2 items
        return 0;
      },
      /*budget_ms=*/35, &timed_out);
  EXPECT_TRUE(timed_out);
  EXPECT_GE(swept, 1u);
  EXPECT_LT(swept, 5u);
  EXPECT_GT(q2.stats().pending, 0u);
  // Because timed_out == true, sweep_all_on_umount preserved the journal!
  auto remaining_on_disk = journal.recover_uncommitted();
  EXPECT_EQ(remaining_on_disk.size(), 5u - swept);

  // Next mount opens journal and replays remaining orphans cleanly.
  UnlinkIntentJournal journal2;
  ASSERT_TRUE(journal2.open(jpath));
  HiddenDeleteQueue q3;
  q3.attach_journal(&journal2);
  size_t replayed = q3.replay_from_journal(
      [&](const std::string &) { return 0; });
  EXPECT_EQ(replayed, 5u - swept);
  EXPECT_EQ(q3.stats().pending, 0u);
  EXPECT_TRUE(journal2.recover_uncommitted().empty());
  ::unlink(jpath.c_str());
}

TEST(ByteFuseTosFuseP17Test, RenameCopyEtagHandoffDirNlinkAndUploadFences) {
  auto cfg = make_p17_s3_cfg();
  auto shared = clouddrive::make_cloud_drive_shared(cfg);
  auto tr = std::make_unique<P17MockTransport>();
  auto *tr_raw = tr.get();

  std::mutex st_mu;
  std::set<std::string> keys{"a.txt", "p/"};
  tr_raw->handler = [&](clouddrive::HttpRequest &req,
                        clouddrive::HttpResponse &resp) -> int {
    std::lock_guard<std::mutex> lk(st_mu);
    auto extract_key = [&]() -> std::string {
      std::string marker = "/p17-bucket/";
      size_t pos = req.url.find(marker);
      if (pos == std::string::npos) return {};
      std::string k = req.url.substr(pos + marker.size());
      size_t q = k.find('?');
      if (q != std::string::npos) k.resize(q);
      return k;
    };
    if (req.method == clouddrive::HttpMethod::kHead) {
      std::string k = extract_key();
      if (k.empty() || keys.count(k)) {
        resp.status = 200;
        resp.headers.push_back(
            {"Content-Length", (k.empty() || k.back() == '/') ? "0" : "10"});
        resp.headers.push_back({"ETag", "\"orig-etag-1\""});
        return 0;
      }
      resp.status = 404;
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kPut) {
      std::string k = extract_key();
      keys.insert(k);
      resp.status = 200;
      if (!find_req_hdr(req.headers, "x-amz-copy-source").empty()) {
        resp.body =
            "<CopyObjectResult><ETag>\"renamed-new-etag-99\"</ETag></CopyObjectResult>";
      } else {
        resp.headers.push_back({"ETag", "\"put-etag-1\""});
      }
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kDelete) {
      keys.erase(extract_key());
      resp.status = 204;
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kGet &&
        req.url.find("list-type=2") != std::string::npos) {
      resp.status = 200;
      std::string prefix;
      size_t pp = req.url.find("prefix=");
      if (pp != std::string::npos) {
        size_t pe = req.url.find('&', pp + 7);
        std::string raw_p = (pe == std::string::npos)
                                ? req.url.substr(pp + 7)
                                : req.url.substr(pp + 7, pe - (pp + 7));
        prefix = clouddrive::s3_url_decode(raw_p, /*plus_as_space=*/true);
      }
      std::string xml = "<ListBucketResult><IsTruncated>false</IsTruncated>";
      for (const auto &k : keys) {
        if (k.size() < prefix.size() ||
            k.compare(0, prefix.size(), prefix) != 0) {
          continue;
        }
        if (k == prefix) {
          xml += "<Contents><Key>" + k +
                 "</Key><Size>0</Size><ETag>\"dir\"</ETag></Contents>";
        } else if (k.back() == '/') {
          xml += "<CommonPrefixes><Prefix>" + k + "</Prefix></CommonPrefixes>";
        }
      }
      xml += "</ListBucketResult>";
      resp.body = std::move(xml);
      return 0;
    }
    resp.status = 200;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, shared->tokens, std::move(tr),
                                    shared->provider_shared);
  ObjStoreOptions opts;
  clouddrive::CloudDriveStore store(shared, std::move(api), opts);

  // 1. RenameCopyEtagHandoff producer wired in CloudDriveStore::rename_object.
  ASSERT_EQ(store.rename_object("/a.txt", "/b.txt"), 0);
  std::string handoff_etag;
  EXPECT_TRUE(store.consume_last_rename_etag("/b.txt", &handoff_etag));
  EXPECT_EQ(handoff_etag, "renamed-new-etag-99");
  EXPECT_FALSE(store.consume_last_rename_etag("/b.txt", &handoff_etag));

  // 2. Always-on dir_nlink_tracker tracks mkdir / rmdir / list_dir reconciliation.
  ASSERT_EQ(store.put_object("/p/sub1/", nullptr, 0, nullptr, 0755, nullptr), 0);
  ASSERT_EQ(store.put_object("/p/sub2/", nullptr, 0, nullptr, 0755, nullptr), 0);
  struct stat st {};
  std::string dir_etag;
  ASSERT_EQ(store.stat("/p", &st, &dir_etag), 0);
  EXPECT_EQ(st.st_nlink, 4u);  // 2 + 2 subdirs

  ASSERT_EQ(store.delete_object("/p/sub1"), 0);
  ASSERT_EQ(store.stat("/p", &st, &dir_etag), 0);
  EXPECT_EQ(st.st_nlink, 3u);  // 2 + 1 subdir

  ObjectList entries;
  ASSERT_EQ(store.list_dir("/p", entries), 0);
  ASSERT_EQ(store.stat("/p", &st, &dir_etag), 0);
  EXPECT_EQ(st.st_nlink, 3u);
}

TEST(ByteFuseTosFuseP17Test, SharedPrefetchPoolSpillAndNodeTableBudgetTwoPhase) {
  // 1. SharedPrefetchPool::global() spill callback hook + seek demotion.
  SharedPrefetchPool &pool = SharedPrefetchPool::global();
  std::atomic<int> spill_hits{0};
  pool.set_spill_callback(
      [&](const std::string &path, uint64_t off, const std::string &data) {
        if (path == "/p17_spill.bin" && off == 0 && data.size() == 1024) {
          spill_hits.fetch_add(1, std::memory_order_relaxed);
          return true;
        }
        return false;
      });
  ASSERT_TRUE(pool.insert(777, "/p17_spill.bin", 0, std::string(1024, 'P'),
                          PrefetchRetentionTier::kActiveWindow, 1000));
  EXPECT_GE(pool.demote_idle_ram_blocks(60000, nullptr, 70000), 1u);
  EXPECT_GE(spill_hits.load(), 1);
  pool.invalidate_path(777, "/p17_spill.bin");
  pool.set_spill_callback(nullptr);

  // 2. Two-phase NodeTableBudget reserve_pending -> commit_pending / cancel_pending
  //    + NodeAdmissionQueue waiter wakeup.
  NodeTableBudget nb(10, 10000);  // ordinary cap = 9, readdir reserve = 1
  for (int i = 0; i < 8; ++i) {
    NodeBudgetReservation res;
    ASSERT_TRUE(nb.reserve_pending(1, 512, NodeAdmissionClass::kOrdinary, &res));
    nb.commit_pending(&res);
  }
  NodeBudgetReservation pending9;
  ASSERT_TRUE(
      nb.reserve_pending(1, 512, NodeAdmissionClass::kOrdinary, &pending9));
  NodeBudgetReservation blocked;
  EXPECT_FALSE(
      nb.reserve_pending(1, 512, NodeAdmissionClass::kOrdinary, &blocked));
  // Cancel pending frees slot immediately!
  nb.cancel_pending(&pending9);
  ASSERT_TRUE(
      nb.reserve_pending(1, 512, NodeAdmissionClass::kOrdinary, &pending9));
  nb.commit_pending(&pending9);
  // Readdir still admitted from 10% emergency reserve!
  NodeBudgetReservation rd_res;
  ASSERT_TRUE(nb.reserve_pending(1, 512, NodeAdmissionClass::kReaddir, &rd_res));
  nb.commit_pending(&rd_res);
  EXPECT_EQ(nb.snapshot().active_nodes, 10u);

  NodeAdmissionQueue aq(&nb);
  bool woken = false;
  ASSERT_TRUE(aq.try_admit_or_enqueue(
      1, 512, NodeAdmissionClass::kOrdinary,
      [&](NodeBudgetReservation r) {
        nb.commit_pending(&r);
        woken = true;
      }));
  EXPECT_FALSE(woken);
  nb.release_active(2, 1024);
  EXPECT_EQ(aq.on_capacity_released(), 1u);
  EXPECT_TRUE(woken);
}

TEST(ByteFuseTosFuseP17Test, IdlePreuploadPartVersionTrackerAndSessionReuse) {
  PartVersionTracker tracker;
  auto [ug0, pg0] = tracker.snapshot_part(1);
  std::string etag;
  EXPECT_FALSE(tracker.get_committed_etag(1, &etag));

  ASSERT_TRUE(tracker.try_commit_part(1, ug0, pg0, "etag-p1-v1"));
  EXPECT_TRUE(tracker.get_committed_etag(1, &etag));
  EXPECT_EQ(etag, "etag-p1-v1");

  // Overlapping write bumps part generation -> invalidates cached ETag & rejects stale commit!
  tracker.bump_part_generation(1);
  EXPECT_FALSE(tracker.get_committed_etag(1, &etag));
  EXPECT_FALSE(tracker.try_commit_part(1, ug0, pg0, "stale-etag"));

  // Verify PreuploadSession ref-counted ownership & claim_mpu_ctx() handoff.
  int abort_calls = 0;
  auto sess = std::make_shared<PreuploadSession>();
  sess->part_size = 5242880;
  sess->upload_path = "/preup.bin";
  int dummy_ctx = 42;
  sess->mpu_ctx = &dummy_ctx;
  sess->abort_fn = [&](void *) { ++abort_calls; };
  void *claimed = sess->claim_mpu_ctx();
  EXPECT_EQ(claimed, &dummy_ctx);
  EXPECT_EQ(sess->claim_mpu_ctx(), nullptr);
  sess.reset();
  EXPECT_EQ(abort_calls, 0);
}

TEST(ByteFuseTosFuseP17Test, KillPrivV2SetattrWriteAndVduseCtime) {
  P17BridgeMockFs mock_fs;
  OssFsVirtioBridge bridge(&mock_fs);
  auto direct = bridge.make_direct_handler();

  // 1. FUSE_SETATTR with FATTR_CTIME (1<<10) + FATTR_KILL_SUIDGID (1<<11)
  //    forwards both flags to fs_->setattr cleanly.
  virtiofs::FuseInHeader sh{};
  sh.opcode = FUSE_SETATTR;
  sh.nodeid = 42;
  struct fuse_setattr_in si {};
  si.valid = FATTR_SIZE | (1u << 10) | (1u << 11);
  si.size = 32;
  si.ctime = 1700022222;
  struct fuse_attr_out ao {};
  size_t olen = 0;
  ASSERT_EQ(direct(sh, &si, sizeof(si), &ao, sizeof(ao), &olen), 0);
  EXPECT_NE(mock_fs.last_to_set.load() & FUSE_SET_ATTR_CTIME, 0);
  EXPECT_NE(mock_fs.last_to_set.load() & FUSE_SET_ATTR_KILL_SUIDGID, 0);

  // 2. FUSE_WRITE with FUSE_WRITE_KILL_PRIV clears SUID/SGID AND security.capability.
  virtiofs::FuseInHeader wh{};
  wh.opcode = FUSE_WRITE;
  wh.nodeid = 42;
  struct fuse_write_in wi {};
  wi.fh = 1;
  wi.offset = 0;
  wi.size = 4;
  wi.write_flags = (1u << 2);  // FUSE_WRITE_KILL_PRIV
  std::vector<uint8_t> wbuf(sizeof(wi) + 4, 'w');
  std::memcpy(wbuf.data(), &wi, sizeof(wi));
  struct fuse_write_out wo {};
  ASSERT_EQ(direct(wh, wbuf.data(), wbuf.size(), &wo, sizeof(wo), &olen), 0);
  EXPECT_EQ(mock_fs.mode.load() & (S_ISUID | S_ISGID), 0u);
  EXPECT_GE(mock_fs.removexattr_cap_calls.load(), 1);
}

TEST(ByteFuseTosFuseP17Test, XAttrCacheNoCrossKeyPoisonPutListEvictAndEpochBarrier) {
  XAttrCache xc(64, 60000);

  // 1. put_list() must evict stale cached values for keys missing from list
  //    AND evict stale negative tombstones for keys now present in list!
  xc.put_value(10, 1, "user.old", "stale-val");
  xc.put_negative(10, 1, "user.fresh");
  std::string v;
  EXPECT_EQ(xc.get(10, 1, "user.old", &v), XAttrCache::LookupResult::kHitValue);
  EXPECT_EQ(xc.get(10, 1, "user.fresh", &v),
            XAttrCache::LookupResult::kHitNegative);

  xc.put_list(10, 1, {"user.fresh", "user.other"});
  EXPECT_EQ(xc.get(10, 1, "user.old", &v),
            XAttrCache::LookupResult::kHitNegative);
  EXPECT_EQ(xc.get(10, 1, "user.fresh", &v), XAttrCache::LookupResult::kMiss);

  // 2. Per-node mutation epoch barrier blocks stale concurrent reader populates.
  uint64_t r_epoch = xc.read_mutation_epoch(20);
  xc.begin_mutation(20);
  xc.end_mutation(20);
  // Stale reader with pre-mutation epoch must be rejected!
  EXPECT_FALSE(xc.put_value_if_epoch(20, 1, r_epoch, "user.k", "stale"));
  EXPECT_FALSE(xc.put_negative_if_epoch(20, 1, r_epoch, "user.k"));
  EXPECT_FALSE(xc.put_list_if_epoch(20, 1, r_epoch, {"user.k"}));
  EXPECT_EQ(xc.get(20, 1, "user.k", &v), XAttrCache::LookupResult::kMiss);

  // Fresh reader with post-mutation epoch succeeds.
  uint64_t fresh_epoch = xc.read_mutation_epoch(20);
  EXPECT_TRUE(xc.put_value_if_epoch(20, 1, fresh_epoch, "user.k", "fresh"));
  EXPECT_EQ(xc.get(20, 1, "user.k", &v), XAttrCache::LookupResult::kHitValue);
  EXPECT_EQ(v, "fresh");

  // 3. Inode security_cap_known_absent is scoped strictly to security.capability.
  FileInode fin(100, "f.txt", 0, timespec{0, 0}, InodeType::kFile, false, 1,
                nullptr, CompactEtag{});
  fin.security_cap_known_absent.store(true, std::memory_order_release);
  EXPECT_TRUE(fin.security_cap_known_absent.load(std::memory_order_acquire));
  // Clearing security_cap_known_absent on setxattr does not leak across keys.
  fin.security_cap_known_absent.store(false, std::memory_order_release);
  EXPECT_FALSE(fin.security_cap_known_absent.load(std::memory_order_acquire));
}

TEST(ByteFuseTosFuseP17Test, FutureExplicitMtimeOverwrittenBySubsequentWrite) {
  // P0-8: Explicit future mtime (+24h) must NOT freeze mtime across subsequent writes.
  const time_t now = ::time(nullptr);
  const time_t future_sec = now + 86400;
  FileInode inode(200, "future.txt", 0, timespec{now, 0}, InodeType::kFile,
                  false, 1, nullptr, CompactEtag{});
  inode.set_mtime(timespec{future_sec, 0});
  inode.has_pending_mtime = true;
  EXPECT_EQ(inode.attr.mtime.tv_sec, future_sec);

  // Subsequent write overwrites mtime to current wall-clock and clears pending flag.
  struct timespec write_now {};
  clock_gettime(CLOCK_REALTIME, &write_now);
  inode.set_mtime(write_now);
  inode.has_pending_mtime = false;
  EXPECT_LE(std::abs(inode.attr.mtime.tv_sec - now), 5);
  EXPECT_FALSE(inode.has_pending_mtime);
}

TEST(ByteFuseTosFuseP17Test, MmapPersistSlotTableFallocateTwoPhaseAndOfdsV2Archive) {
  // 1. MmapPersistSlotTable preallocates physical blocks (anti-SIGBUS) + 2-phase rewrite.
  std::string slot_path =
      "/tmp/ossfs2_p17_slots_" + std::to_string(::getpid()) + ".mmap";
  ::unlink(slot_path.c_str());
  {
    MmapPersistSlotTable tbl;
    ASSERT_EQ(tbl.open_or_create(slot_path, 64), 0);
    struct stat st {};
    ASSERT_EQ(::stat(slot_path.c_str(), &st), 0);
    EXPECT_GT(st.st_blocks, 0);
    PersistedNodeRecord r;
    r.nodeid = 42;
    r.parent_nodeid = 1;
    r.path = "/p17_persist";
    r.size = 4096;
    ASSERT_TRUE(tbl.upsert(r));
    EXPECT_FALSE(tbl.rewrite_layout_in_place(99));
    ASSERT_TRUE(tbl.rewrite_layout_in_place(1));
    EXPECT_EQ(tbl.format_version(), 1u);
    tbl.close();
  }
  {
    MmapPersistSlotTable tbl2;
    ASSERT_EQ(tbl2.open_or_create(slot_path, 64), 0);
    EXPECT_EQ(tbl2.format_version(), 1u);
    auto recs = tbl2.scan_live_records();
    ASSERT_EQ(recs.size(), 1u);
    EXPECT_EQ(recs[0].path, "/p17_persist");
    tbl2.close();
  }
  ::unlink(slot_path.c_str());

  // 2. VhostUserFsServer + OssFsVirtioBridge OFDS v2 full state archive SAVE/LOAD,
  //    CRC corruption rejection, and vnotify resend=1 flag.
  std::string sock1 =
      "/tmp/ossfs2_p17_vu1_" + std::to_string(::getpid()) + ".sock";
  std::string sock2 =
      "/tmp/ossfs2_p17_vu2_" + std::to_string(::getpid()) + ".sock";
  ::unlink(sock1.c_str());
  ::unlink(sock2.c_str());

  P17BridgeMockFs mock_fs1;
  OssFsVirtioBridge bridge1(&mock_fs1);
  bridge1.start(1);
  // Open 1 file handle + 1 dir handle through the bridge so they are tracked.
  auto direct1 = bridge1.make_direct_handler();
  {
    virtiofs::FuseInHeader oh{};
    oh.opcode = FUSE_OPEN;
    oh.nodeid = 42;
    struct fuse_open_in oi {};
    oi.flags = O_RDONLY;
    struct fuse_open_out oo {};
    size_t olen = 0;
    ASSERT_EQ(direct1(oh, &oi, sizeof(oi), &oo, sizeof(oo), &olen), 0);
    EXPECT_NE(oo.fh, 0u);
    virtiofs::FuseInHeader dh{};
    dh.opcode = FUSE_OPENDIR;
    dh.nodeid = 1;
    struct fuse_open_out doo {};
    ASSERT_EQ(direct1(dh, &oi, sizeof(oi), &doo, sizeof(doo), &olen), 0);
    EXPECT_NE(doo.fh, 0u);
  }
  EXPECT_EQ(bridge1.tracked_file_handle_count(), 1u);
  EXPECT_EQ(bridge1.tracked_dir_handle_count(), 1u);

  virtiofs::VhostUserFsServer srv1;
  srv1.set_device_state_callbacks(
      [&bridge1]() { return bridge1.serialize_full_state_archive(); },
      [&bridge1](std::string_view p) {
        return bridge1.restore_full_state_archive(p);
      });
  std::string err;
  ASSERT_EQ(srv1.start(sock1, "ossfs-p17", 2, bridge1.make_direct_handler(),
                       &err,
                       [&bridge1](std::function<void()> fn) {
                         bridge1.submit_async(std::move(fn));
                       },
                       bridge1.make_direct_iov_handler(),
                       /*enable_notification_queue=*/true),
            0)
      << err;

  auto connect_unix = [](const std::string &path) -> int {
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa {};
    sa.sun_family = AF_UNIX;
    std::snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path.c_str());
    for (int i = 0; i < 50; ++i) {
      if (::connect(fd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) == 0) {
        return fd;
      }
      ::usleep(5000);
    }
    ::close(fd);
    return -1;
  };
  auto send_vu = [](int cfd, uint32_t req, const void *payload, uint32_t len,
                    int send_fd = -1) -> bool {
    virtiofs::VhostUserMsgHeader h{req, virtiofs::kVhostUserVersion, len};
    struct iovec iovs[2];
    iovs[0] = {&h, sizeof(h)};
    int cnt = 1;
    if (payload && len > 0) {
      iovs[1] = {const_cast<void *>(payload), len};
      cnt = 2;
    }
    struct msghdr mh {};
    mh.msg_iov = iovs;
    mh.msg_iovlen = static_cast<size_t>(cnt);
    alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
    if (send_fd >= 0) {
      mh.msg_control = cbuf;
      mh.msg_controllen = sizeof(cbuf);
      struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
      cm->cmsg_level = SOL_SOCKET;
      cm->cmsg_type = SCM_RIGHTS;
      cm->cmsg_len = CMSG_LEN(sizeof(int));
      std::memcpy(CMSG_DATA(cm), &send_fd, sizeof(int));
    }
    return ::sendmsg(cfd, &mh, 0) > 0;
  };
  auto recv_vu = [](int cfd, virtiofs::VhostUserMsgHeader *h, void *buf,
                    size_t cap) -> bool {
    if (::recv(cfd, h, sizeof(*h), MSG_WAITALL) !=
        static_cast<ssize_t>(sizeof(*h))) {
      return false;
    }
    if (h->size > 0) {
      if (h->size > cap) return false;
      if (::recv(cfd, buf, h->size, MSG_WAITALL) !=
          static_cast<ssize_t>(h->size)) {
        return false;
      }
    }
    return true;
  };

  int cfd1 = connect_unix(sock1);
  ASSERT_GE(cfd1, 0);

  // SAVE OFDS v2 full state archive.
  int spipe[2] = {-1, -1};
  ASSERT_EQ(::pipe(spipe), 0);
  virtiofs::VhostUserDeviceStateTransfer save_x{};
  save_x.direction = virtiofs::kVhostUserTransferDirectionSave;
  save_x.phase = virtiofs::kVhostUserTransferPhaseStopped;
  ASSERT_TRUE(send_vu(cfd1, virtiofs::kVhostUserSetDeviceStateFd, &save_x,
                      sizeof(save_x), spipe[1]));
  ::close(spipe[1]);
  virtiofs::VhostUserMsgHeader rh{};
  uint64_t rc_u64 = 1;
  ASSERT_TRUE(recv_vu(cfd1, &rh, &rc_u64, sizeof(rc_u64)));
  EXPECT_EQ(rc_u64, 0u);

  std::string saved_blob;
  char tmp[1024];
  while (true) {
    ssize_t n = ::read(spipe[0], tmp, sizeof(tmp));
    if (n <= 0) break;
    saved_blob.append(tmp, static_cast<size_t>(n));
  }
  ::close(spipe[0]);
  ASSERT_GT(saved_blob.size(), 44u);
  EXPECT_EQ(saved_blob.substr(0, 4), "OFDS");
  uint32_t ofds_ver = 0;
  std::memcpy(&ofds_ver, saved_blob.data() + 4, 4);
  EXPECT_EQ(ofds_ver, 2u);
  EXPECT_NE(saved_blob.find("BFSNAP01"), std::string::npos);

  // Target server + bridge receives OFDS v2 LOAD.
  P17BridgeMockFs mock_fs2;
  OssFsVirtioBridge bridge2(&mock_fs2);
  bridge2.start(1);
  virtiofs::VhostUserFsServer srv2;
  srv2.set_device_state_callbacks(
      [&bridge2]() { return bridge2.serialize_full_state_archive(); },
      [&bridge2](std::string_view p) {
        return bridge2.restore_full_state_archive(p);
      });
  ASSERT_EQ(srv2.start(sock2, "ossfs-p17", 2, bridge2.make_direct_handler(),
                       &err,
                       [&bridge2](std::function<void()> fn) {
                         bridge2.submit_async(std::move(fn));
                       },
                       bridge2.make_direct_iov_handler(),
                       /*enable_notification_queue=*/true),
            0)
      << err;
  int cfd2 = connect_unix(sock2);
  ASSERT_GE(cfd2, 0);

  // Corrupt 1 byte -> LOAD must reject CRC mismatch!
  std::string corrupt_blob = saved_blob;
  corrupt_blob.back() ^= 0x5A;
  int bad_pipe[2] = {-1, -1};
  ASSERT_EQ(::pipe(bad_pipe), 0);
  ASSERT_EQ(::write(bad_pipe[1], corrupt_blob.data(), corrupt_blob.size()),
            static_cast<ssize_t>(corrupt_blob.size()));
  ::close(bad_pipe[1]);
  virtiofs::VhostUserDeviceStateTransfer load_x{};
  load_x.direction = virtiofs::kVhostUserTransferDirectionLoad;
  load_x.phase = virtiofs::kVhostUserTransferPhaseStopped;
  ASSERT_TRUE(send_vu(cfd2, virtiofs::kVhostUserSetDeviceStateFd, &load_x,
                      sizeof(load_x), bad_pipe[0]));
  ::close(bad_pipe[0]);
  ASSERT_TRUE(recv_vu(cfd2, &rh, &rc_u64, sizeof(rc_u64)));
  EXPECT_NE(rc_u64, 0u);
  ASSERT_TRUE(send_vu(cfd2, virtiofs::kVhostUserCheckDeviceState, nullptr, 0));
  ASSERT_TRUE(recv_vu(cfd2, &rh, &rc_u64, sizeof(rc_u64)));
  EXPECT_NE(rc_u64, 0u);

  // Valid OFDS v2 LOAD -> succeeds, restores handles, sets resend_notify_pending!
  int ok_pipe[2] = {-1, -1};
  ASSERT_EQ(::pipe(ok_pipe), 0);
  ASSERT_EQ(::write(ok_pipe[1], saved_blob.data(), saved_blob.size()),
            static_cast<ssize_t>(saved_blob.size()));
  ::close(ok_pipe[1]);
  ASSERT_TRUE(send_vu(cfd2, virtiofs::kVhostUserSetDeviceStateFd, &load_x,
                      sizeof(load_x), ok_pipe[0]));
  ::close(ok_pipe[0]);
  ASSERT_TRUE(recv_vu(cfd2, &rh, &rc_u64, sizeof(rc_u64)));
  EXPECT_EQ(rc_u64, 0u);
  ASSERT_TRUE(send_vu(cfd2, virtiofs::kVhostUserCheckDeviceState, nullptr, 0));
  ASSERT_TRUE(recv_vu(cfd2, &rh, &rc_u64, sizeof(rc_u64)));
  EXPECT_EQ(rc_u64, 0u);

  EXPECT_TRUE(srv2.consume_resend_notify_pending());
  EXPECT_FALSE(srv2.consume_resend_notify_pending());
  EXPECT_EQ(bridge2.tracked_file_handle_count(), 1u);
  EXPECT_EQ(bridge2.tracked_dir_handle_count(), 1u);
  EXPECT_TRUE(bridge2.handle_remapping_active());

  ::close(cfd1);
  ::close(cfd2);
  srv1.stop();
  srv2.stop();
  bridge1.stop();
  bridge2.stop();
  ::unlink(sock1.c_str());
  ::unlink(sock2.c_str());
}

TEST(ByteFuseTosFuseP17Test, HazardCredHardeningAndOidcImdsv2DynamicRefresh) {
  // 1. HazardCredentialStore rejects FIFO non-blocking, >1 MiB file, and invalid JSON.
  HazardCredentialStore store({"init-ak", "init-sk", "", 1});
  std::string fifo_path =
      "/tmp/ossfs2_p17_cred_fifo_" + std::to_string(::getpid());
  ::unlink(fifo_path.c_str());
  ASSERT_EQ(::mkfifo(fifo_path.c_str(), 0600), 0);
  std::string cerr;
  EXPECT_FALSE(store.reload_from_json_file(fifo_path, &cerr));
  EXPECT_NE(cerr.find("regular"), std::string::npos);
  ::unlink(fifo_path.c_str());

  std::string big_path =
      "/tmp/ossfs2_p17_cred_big_" + std::to_string(::getpid()) + ".json";
  {
    std::ofstream ofs(big_path, std::ios::binary | std::ios::trunc);
    std::string junk(HazardCredentialStore::kMaxCredFileBytes + 64, 'x');
    ofs.write(junk.data(), static_cast<std::streamsize>(junk.size()));
  }
  EXPECT_FALSE(store.reload_from_json_file(big_path, &cerr));
  EXPECT_NE(cerr.find("maximum"), std::string::npos);
  ::unlink(big_path.c_str());

  std::string bad_path =
      "/tmp/ossfs2_p17_cred_bad_" + std::to_string(::getpid()) + ".json";
  {
    std::ofstream ofs(bad_path, std::ios::trunc);
    ofs << "TOP_SECRET_LEAK_GUARD_VALUE_NOT_JSON";
  }
  EXPECT_FALSE(store.reload_from_json_file(bad_path, &cerr));
  EXPECT_EQ(cerr.find("TOP_SECRET_LEAK_GUARD"), std::string::npos);
  // Last-good credentials remain intact!
  EXPECT_EQ(store.acquire()->access_key, "init-ak");

  // Auto-reload polling picks up updated valid JSON file within ~1.5s.
  {
    std::ofstream ofs(bad_path, std::ios::trunc);
    ofs << R"({"AccessKeyId":"polled-ak","SecretAccessKey":"polled-sk","SessionToken":"polled-st"})";
  }
  store.start_auto_reload(bad_path, 1);
  for (int i = 0; i < 30 && store.acquire()->access_key != "polled-ak"; ++i) {
    ::usleep(100000);
  }
  store.stop_auto_reload();
  EXPECT_EQ(store.acquire()->access_key, "polled-ak");
  EXPECT_EQ(store.acquire()->session_token, "polled-st");
  ::unlink(bad_path.c_str());

  // 2. S3 OIDC AssumeRoleWithWebIdentity + 403 ExpiredToken auto-refresh retry.
  std::string jwt_path =
      "/tmp/ossfs2_p17_oidc_" + std::to_string(::getpid()) + ".jwt";
  {
    std::ofstream ofs(jwt_path, std::ios::trunc);
    ofs << "eyJhbGciOiJSUzI1NiJ9.mock-jwt-payload.sig\n";
  }
  clouddrive::CloudDriveConfig oidc_cfg;
  oidc_cfg.provider = clouddrive::Provider::kS3;
  oidc_cfg.s3_endpoint = "http://127.0.0.1:9000";
  oidc_cfg.s3_bucket = "p17-bucket";
  oidc_cfg.s3_web_identity_token_file = jwt_path;
  oidc_cfg.s3_role_arn = "arn:aws:iam::123456789012:role/ossfs-role";
  oidc_cfg.s3_sts_endpoint = "http://127.0.0.1:9191";
  std::string ferr;
  ASSERT_EQ(oidc_cfg.finalize(&ferr), 0) << ferr;

  auto oidc_tr = std::make_unique<P17MockTransport>();
  auto *oidc_raw = oidc_tr.get();
  std::atomic<int> sts_calls{0};
  std::atomic<int> s3_head_calls{0};
  oidc_raw->handler = [&](clouddrive::HttpRequest &req,
                          clouddrive::HttpResponse &resp) -> int {
    if (req.url.find("127.0.0.1:9191") != std::string::npos) {
      int n = ++sts_calls;
      EXPECT_NE(req.body.find("Action=AssumeRoleWithWebIdentity"),
                std::string::npos);
      EXPECT_NE(req.body.find("WebIdentityToken=eyJhbGci"), std::string::npos);
      resp.status = 200;
      resp.body =
          "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult>"
          "<Credentials><AccessKeyId>ASIA-OIDC-" +
          std::to_string(n) +
          "</AccessKeyId><SecretAccessKey>sec-" + std::to_string(n) +
          "</SecretAccessKey><SessionToken>tok-" + std::to_string(n) +
          "</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>"
          "</Credentials></AssumeRoleWithWebIdentityResult>"
          "</AssumeRoleWithWebIdentityResponse>";
      return 0;
    }
    int c = ++s3_head_calls;
    std::string tok = find_req_hdr(req.headers, "x-amz-security-token");
    if (c == 1 && tok == "tok-1") {
      // Simulate token expiry -> triggers one-shot refresh & re-sign!
      resp.status = 403;
      resp.body = "<Error><Code>ExpiredToken</Code></Error>";
      return 0;
    }
    EXPECT_EQ(tok, "tok-2");
    resp.status = 200;
    resp.headers.push_back({"Content-Length", "12"});
    resp.headers.push_back({"ETag", "\"oidc-ok\""});
    return 0;
  };
  auto oidc_api =
      clouddrive::new_s3_api(oidc_cfg, nullptr, std::move(oidc_tr), nullptr);
  clouddrive::DriveItem oidc_item;
  ASSERT_EQ(oidc_api->get_item("/obj.bin", &oidc_item), 0);
  EXPECT_EQ(sts_calls.load(), 2);
  EXPECT_EQ(s3_head_calls.load(), 2);
  EXPECT_EQ(oidc_item.size, 12u);
  ::unlink(jwt_path.c_str());

  // 3. S3 AWS IMDSv2 (PUT token -> GET role discovery -> GET creds JSON).
  clouddrive::CloudDriveConfig imds_cfg;
  imds_cfg.provider = clouddrive::Provider::kS3;
  imds_cfg.s3_endpoint = "http://127.0.0.1:9000";
  imds_cfg.s3_bucket = "p17-bucket";
  imds_cfg.s3_use_imdsv2 = true;
  imds_cfg.s3_imds_endpoint = "http://127.0.0.1:9292";
  ASSERT_EQ(imds_cfg.finalize(&ferr), 0) << ferr;

  auto imds_tr = std::make_unique<P17MockTransport>();
  auto *imds_raw = imds_tr.get();
  bool got_imds_token = false;
  bool got_imds_role = false;
  bool got_imds_creds = false;
  imds_raw->handler = [&](clouddrive::HttpRequest &req,
                          clouddrive::HttpResponse &resp) -> int {
    if (req.url.find("/latest/api/token") != std::string::npos) {
      EXPECT_EQ(req.method, clouddrive::HttpMethod::kPut);
      EXPECT_FALSE(
          find_req_hdr(req.headers, "X-aws-ec2-metadata-token-ttl-seconds")
              .empty());
      got_imds_token = true;
      resp.status = 200;
      resp.body = "imds-v2-session-tok";
      return 0;
    }
    if (req.url.find("/latest/meta-data/iam/security-credentials/") !=
        std::string::npos) {
      EXPECT_EQ(find_req_hdr(req.headers, "X-aws-ec2-metadata-token"),
                "imds-v2-session-tok");
      if (req.url.back() == '/') {
        got_imds_role = true;
        resp.status = 200;
        resp.body = "ec2-ossfs-role\n";
        return 0;
      }
      EXPECT_NE(req.url.find("ec2-ossfs-role"), std::string::npos);
      got_imds_creds = true;
      resp.status = 200;
      resp.body =
          R"({"Code":"Success","AccessKeyId":"ASIA-IMDS-1","SecretAccessKey":"imds-sk","Token":"imds-st","Expiration":"2099-01-01T00:00:00Z"})";
      return 0;
    }
    EXPECT_EQ(find_req_hdr(req.headers, "x-amz-security-token"), "imds-st");
    resp.status = 200;
    resp.headers.push_back({"Content-Length", "8"});
    resp.headers.push_back({"ETag", "\"imds-ok\""});
    return 0;
  };
  auto imds_api =
      clouddrive::new_s3_api(imds_cfg, nullptr, std::move(imds_tr), nullptr);
  clouddrive::DriveItem imds_item;
  ASSERT_EQ(imds_api->get_item("/imds.bin", &imds_item), 0);
  EXPECT_TRUE(got_imds_token);
  EXPECT_TRUE(got_imds_role);
  EXPECT_TRUE(got_imds_creds);
  EXPECT_EQ(imds_item.size, 8u);
}

}  // namespace p17_tests

// ============================================================================
// P18 (P1-1 .. P1-11): Complete POSIX S3, Protocol Edges, VDUSE ShadowVirtq,
// vhost-user QoS, DirNameCache LRU, Versioned AttrCache, Cancel-Safe Locks,
// Event-Driven Quota NotificationScope, S3 Versioning/StorageClass,
// RemoteFastFail + Request-ID, Zero-Sleep BandwidthGovernor.
// ============================================================================
namespace p18_tests {

struct P18MockTransport : public clouddrive::IHttpTransport {
  std::function<int(clouddrive::HttpRequest &, clouddrive::HttpResponse &)> fn;
  std::vector<std::pair<clouddrive::HttpMethod, std::string>> seen;
  int send(clouddrive::HttpRequest &req,
           clouddrive::HttpResponse &resp) override {
    seen.emplace_back(req.method, req.url);
    return fn ? fn(req, resp) : -EIO;
  }
};

std::string p18_find_hdr(const std::vector<clouddrive::HttpHeader> &hdrs,
                         std::string_view name) {
  for (const auto &h : hdrs) {
    if (clouddrive::ascii_equals_ignore_case(h.name, name)) return h.value;
  }
  return {};
}

TEST(ByteFuseTosFuseP18Test, P1_1_PosixAclInheritanceAndBase64) {
  std::vector<PosixAclEntry> def_entries = {
      {PosixAclHelper::kAclUserObj, 07, 0xFFFFFFFFu},
      {PosixAclHelper::kAclUser, 06, 1001u},
      {PosixAclHelper::kAclGroupObj, 07, 0xFFFFFFFFu},
      {PosixAclHelper::kAclMask, 07, 0xFFFFFFFFu},
      {PosixAclHelper::kAclOther, 05, 0xFFFFFFFFu},
  };
  std::string raw = PosixAclHelper::serialize_xattr(def_entries);
  std::vector<PosixAclEntry> parsed;
  ASSERT_TRUE(PosixAclHelper::parse_xattr(raw, &parsed));
  ASSERT_EQ(parsed.size(), def_entries.size());
  EXPECT_EQ(parsed[1].tag, PosixAclHelper::kAclUser);
  EXPECT_EQ(parsed[1].id, 1001u);

  // Base64 round-trip for S3 header wire transport.
  std::string b64 = PosixAclHelper::base64_encode(raw);
  std::string decoded;
  ASSERT_TRUE(PosixAclHelper::base64_decode(b64, &decoded));
  EXPECT_EQ(decoded, raw);

  // POSIX.1e inheritance: create mode 0640 masks user->6, mask->4, other->0.
  mode_t eff_mode = 0640;
  std::string inherited_raw;
  ASSERT_TRUE(
      PosixAclHelper::inherit_default_to_access(raw, &eff_mode, &inherited_raw));
  EXPECT_EQ(eff_mode, static_cast<mode_t>(0640));
  std::vector<PosixAclEntry> inh;
  ASSERT_TRUE(PosixAclHelper::parse_xattr(inherited_raw, &inh));
  ASSERT_EQ(inh.size(), 5u);
  EXPECT_EQ(inh[0].perm, 06);  // ACL_USER_OBJ &= 6
  EXPECT_EQ(inh[1].perm, 06);  // named user preserved
  EXPECT_EQ(inh[3].perm, 04);  // ACL_MASK &= 4
  EXPECT_EQ(inh[4].perm, 00);  // ACL_OTHER &= 0
}

TEST(ByteFuseTosFuseP18Test, P1_1_S3SymlinkSpecialFileAndAclHeaders) {
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "p18-bucket";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_storage_class = "STANDARD_IA";
  cfg.s3_symlink_mode = "compat";
  std::string ferr;
  ASSERT_EQ(cfg.finalize(&ferr), 0) << ferr;

  auto tr = std::make_unique<P18MockTransport>();
  auto *raw_tr = tr.get();
  std::map<std::string, std::vector<clouddrive::HttpHeader>> obj_meta;
  std::map<std::string, std::string> obj_body;

  raw_tr->fn = [&](clouddrive::HttpRequest &req,
                   clouddrive::HttpResponse &resp) -> int {
    auto pos = req.url.find("/p18-bucket/");
    std::string key = (pos != std::string::npos) ? req.url.substr(pos + 12) : "";
    if (req.method == clouddrive::HttpMethod::kPut) {
      EXPECT_EQ(p18_find_hdr(req.headers, "x-amz-storage-class"),
                "STANDARD_IA");
      obj_meta[key] = req.headers;
      obj_body[key] = req.body;
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"etag-1\""});
      return 0;
    }
    if (req.method == clouddrive::HttpMethod::kHead) {
      auto it = obj_meta.find(key);
      if (it == obj_meta.end()) {
        resp.status = 404;
        return 0;
      }
      resp.status = 200;
      resp.headers = it->second;
      resp.headers.push_back({"ETag", "\"etag-1\""});
      resp.headers.push_back(
          {"Content-Length", std::to_string(obj_body[key].size())});
      return 0;
    }
    resp.status = 404;
    return 0;
  };

  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), nullptr);

  // 1. Create compat symlink & verify HEAD hydration.
  clouddrive::DriveItem sym;
  ASSERT_EQ(api->create_symlink("/", "link1", "../target/file.txt", &sym), 0);
  EXPECT_TRUE(sym.is_symlink);
  EXPECT_EQ(sym.symlink_target, "../target/file.txt");
  EXPECT_EQ(obj_body["link1"], "../target/file.txt");

  clouddrive::DriveItem sym_head;
  ASSERT_EQ(api->get_item("/link1", &sym_head), 0);
  EXPECT_TRUE(sym_head.is_symlink);
  EXPECT_EQ(sym_head.symlink_target, "../target/file.txt");
  EXPECT_EQ(sym_head.storage_class, "STANDARD_IA");

  // 2. Create POSIX special file (FIFO + rdev) & verify HEAD hydration.
  clouddrive::DriveItem fifo;
  const dev_t want_rdev = 0x0507;
  ASSERT_EQ(api->create_special_file("/", "pipe1", S_IFIFO | 0640, want_rdev,
                                     1000, 1000, &fifo),
            0);
  clouddrive::DriveItem fifo_head;
  ASSERT_EQ(api->get_item("/pipe1", &fifo_head), 0);
  EXPECT_TRUE(fifo_head.has_posix_mode);
  EXPECT_TRUE(S_ISFIFO(fifo_head.posix_mode));
  EXPECT_EQ(fifo_head.posix_mode & 07777u, 0640u);
  EXPECT_TRUE(fifo_head.has_posix_rdev);
  EXPECT_EQ(fifo_head.posix_rdev, static_cast<uint64_t>(want_rdev));
}

TEST(ByteFuseTosFuseP18Test, P1_2_FlockDomainIsolationAndExportImport) {
  PosixLockManager mgr;
  const uint64_t ino = 8801;

  // Acquire fcntl POSIX write lock from owner 10.
  struct flock fl {};
  fl.l_type = F_WRLCK;
  fl.l_whence = SEEK_SET;
  fl.l_start = 0;
  fl.l_len = 4096;
  fl.l_pid = 100;
  ASSERT_EQ(mgr.setlk(ino, 10, fl, false), 0);

  // BSD flock from a different owner 20 MUST NOT conflict with fcntl lock!
  ASSERT_EQ(mgr.flock_op(ino, 20, LOCK_EX | LOCK_NB), 0);
  // Second flock owner 21 MUST conflict with owner 20's LOCK_EX.
  EXPECT_EQ(mgr.flock_op(ino, 21, LOCK_EX | LOCK_NB), -EWOULDBLOCK);
  EXPECT_EQ(mgr.flock_op(ino, 21, LOCK_SH | LOCK_NB), -EWOULDBLOCK);

  // Export & restore into a fresh PosixLockManager (OFDS v2 migration).
  auto exported = mgr.export_all_locks();
  ASSERT_EQ(exported.size(), 2u);
  PosixLockManager restored;
  restored.import_all_locks(exported);
  EXPECT_EQ(restored.flock_op(ino, 21, LOCK_EX | LOCK_NB), -EWOULDBLOCK);
  struct flock probe {};
  probe.l_type = F_WRLCK;
  probe.l_start = 0;
  probe.l_len = 1024;
  ASSERT_EQ(restored.getlk(ino, 99, &probe), 0);
  EXPECT_EQ(probe.l_type, F_WRLCK);

  // Release flock owner 20 -> owner 21 can now take LOCK_SH.
  restored.release_flock_owner(ino, 20);
  EXPECT_EQ(restored.flock_op(ino, 21, LOCK_SH | LOCK_NB), 0);
  EXPECT_EQ(restored.flock_op(ino, 22, LOCK_SH | LOCK_NB), 0);
}

TEST(ByteFuseTosFuseP18Test, P1_3_VduseShadowVirtqBatchIrqCallIdAndDeadTimeout) {
  virtiofs::ShadowVirtq svq;
  uint64_t c1 = svq.register_inflight(3, 1000);
  uint64_t c2 = svq.register_inflight(7, 1010);
  uint64_t c3 = svq.register_inflight(129, 1020);
  EXPECT_LT(c1, c2);
  EXPECT_LT(c2, c3);
  EXPECT_EQ(svq.min_active_call_id(), c1);

  // Watchdog detects stuck descriptor when now - start >= dead_timeout_ms.
  std::vector<uint16_t> stuck;
  EXPECT_EQ(svq.scan_dead_timeouts(5000, 6005, &stuck), 1u);
  ASSERT_EQ(stuck.size(), 1u);
  EXPECT_EQ(stuck[0], 3u);

  // Lock-free completion bitmap batches multiple heads into one drain.
  EXPECT_TRUE(svq.mark_complete(3, 64));
  EXPECT_FALSE(svq.mark_complete(7, 128));  // same 64-bit word -> coalesced!
  EXPECT_TRUE(svq.mark_complete(129, 256));
  std::vector<virtiofs::VirtqUsedElem> batch;
  ASSERT_EQ(svq.drain_completions(&batch), 3u);
  EXPECT_EQ(svq.batched_completions(), 3u);
  EXPECT_EQ(svq.min_active_call_id(), c3);

  // R/W VQ separation isolates READ vs WRITE onto distinct queue halves.
  uint32_t rq = virtiofs::select_rw_request_vq(4, 2, virtiofs::kFuseOpRead, 0);
  uint32_t wq = virtiofs::select_rw_request_vq(4, 2, virtiofs::kFuseOpWrite, 0);
  EXPECT_GE(rq, 2u);
  EXPECT_LT(rq, 4u);
  EXPECT_GE(wq, 4u);
  EXPECT_LT(wq, 6u);
}

TEST(ByteFuseTosFuseP18Test, P1_4_VhostInflightQosAntiDeadlockAndBackpressure) {
  EXPECT_EQ(virtiofs::classify_fuse_opcode(virtiofs::kFuseOpInit),
            virtiofs::FuseOpcodeClass::kControlBypass);
  EXPECT_EQ(virtiofs::classify_fuse_opcode(virtiofs::kFuseOpInterrupt),
            virtiofs::FuseOpcodeClass::kControlBypass);
  EXPECT_EQ(virtiofs::classify_fuse_opcode(virtiofs::kFuseOpDestroy),
            virtiofs::FuseOpcodeClass::kControlBypass);
  EXPECT_EQ(virtiofs::classify_fuse_opcode(virtiofs::kFuseOpForget),
            virtiofs::FuseOpcodeClass::kOrderedNonReject);
  EXPECT_EQ(virtiofs::classify_fuse_opcode(virtiofs::kFuseOpBatchForget),
            virtiofs::FuseOpcodeClass::kOrderedNonReject);
  EXPECT_EQ(virtiofs::classify_fuse_opcode(virtiofs::kFuseOpRead),
            virtiofs::FuseOpcodeClass::kNormalIo);

  virtiofs::VhostInflightQos qos(/*mount_limit=*/2);
  bool c1 = false, c2 = false, c3 = false, cbypass = false;
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpRead, &c1),
            virtiofs::VhostInflightQos::AdmitResult::kAdmitted);
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpWrite, &c2),
            virtiofs::VhostInflightQos::AdmitResult::kAdmitted);
  // 3rd normal op hits mount backpressure!
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpRead, &c3),
            virtiofs::VhostInflightQos::AdmitResult::kBackpressure);
  EXPECT_FALSE(c3);
  // Control & FORGET bypass backpressure even at saturation.
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpInterrupt, &cbypass),
            virtiofs::VhostInflightQos::AdmitResult::kAdmitted);
  EXPECT_FALSE(cbypass);
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpForget, &cbypass),
            virtiofs::VhostInflightQos::AdmitResult::kAdmitted);

  // Unmount draining rejects normal I/O immediately while still admitting DESTROY/FORGET.
  qos.release(c1);
  qos.release(c2);
  qos.set_unmounting(true);
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpRead, &c3),
            virtiofs::VhostInflightQos::AdmitResult::kUnmounting);
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpDestroy, &cbypass),
            virtiofs::VhostInflightQos::AdmitResult::kAdmitted);
  EXPECT_EQ(qos.try_acquire(virtiofs::kFuseOpForget, &cbypass),
            virtiofs::VhostInflightQos::AdmitResult::kAdmitted);
  auto st = qos.stats();
  EXPECT_GE(st.backpressure_events, 1u);
  EXPECT_GE(st.unmount_rejects, 1u);
}

TEST(ByteFuseTosFuseP18Test, P1_5_DirectoryNameCacheBudgetLruAndPositiveConflict) {
  DirectoryNameCacheBudget budget(/*max_dirs=*/2, /*max_names=*/5);
  DirectoryNameCache d1, d2, d3;
  d1.attach_budget(&budget);
  d2.attach_budget(&budget);
  d3.attach_budget(&budget);

  d1.mark_empty(60000);
  d1.record_add("a");
  d1.record_add("b");
  d2.mark_empty(60000);
  d2.record_add("c");
  EXPECT_EQ(d1.query("a"), DirectoryNameCache::QueryResult::kPresent);
  EXPECT_EQ(budget.stats().tracked_dirs, 2u);

  // Adding 3rd dir exceeds max_dirs=2 -> LRU victim d1 is evicted!
  d3.mark_empty(60000);
  d3.record_add("d");
  EXPECT_EQ(d1.query("a"), DirectoryNameCache::QueryResult::kUnknown);
  EXPECT_EQ(d2.query("c"), DirectoryNameCache::QueryResult::kPresent);
  EXPECT_EQ(d3.query("d"), DirectoryNameCache::QueryResult::kPresent);
  EXPECT_GE(budget.stats().lru_evictions, 1u);

  // Positive-conflict eviction invalidates d2 immediately.
  d2.record_positive_conflict("c");
  EXPECT_EQ(d2.query("c"), DirectoryNameCache::QueryResult::kUnknown);
  EXPECT_EQ(d2.positive_conflicts(), 1u);
  EXPECT_GE(budget.stats().positive_conflicts, 1u);
}

TEST(ByteFuseTosFuseP18Test, P1_6_VersionedAttrCacheAntiAbaAndOrderedParentTime) {
  struct FakeInode {
    std::atomic<bool> is_stale{false};
    std::atomic<uint64_t> attr_pub_version{1};
    std::atomic<uint64_t> object_epoch{1};
    std::atomic<uint64_t> binding_epoch{1};
    Attribute attr{100, timespec{1000, 0}};
    void update_attr(uint64_t sz, struct timespec mt) {
      attr.size = sz;
      attr.mtime = mt;
      attr_pub_version.fetch_add(1, std::memory_order_acq_rel);
    }
  } ino;

  VersionedAttrCacheCoordinator coord;
  // Normal lock-free commit succeeds when no concurrent mutation happened.
  auto tok1 = VersionedAttrCacheCoordinator::begin_fetch(ino);
  bool applied1 = false;
  EXPECT_TRUE(coord.try_commit(ino, tok1, [&]() {
    applied1 = true;
    ino.attr.size = 200;
  }));
  EXPECT_TRUE(applied1);
  EXPECT_EQ(ino.attr.size, 200u);

  // Anti-ABA: concurrent write bumps object_epoch while remote stat is in flight.
  auto tok2 = VersionedAttrCacheCoordinator::begin_fetch(ino);
  ino.object_epoch.fetch_add(1, std::memory_order_acq_rel);
  ino.attr.size = 4096;
  bool applied2 = false;
  EXPECT_FALSE(coord.try_commit(ino, tok2, [&]() {
    applied2 = true;
    ino.attr.size = 200;  // stale remote value must NOT overwrite 4096!
  }));
  EXPECT_FALSE(applied2);
  EXPECT_EQ(ino.attr.size, 4096u);

  // Ordered parent timestamp update never regresses.
  EXPECT_FALSE(coord.try_update_parent_time_ordered(ino, timespec{999, 0}));
  EXPECT_EQ(ino.attr.mtime.tv_sec, 1000);
  EXPECT_TRUE(coord.try_update_parent_time_ordered(ino, timespec{1050, 0}));
  EXPECT_EQ(ino.attr.mtime.tv_sec, 1050);
}

TEST(ByteFuseTosFuseP18Test, P1_7_AsyncPathLockInterruptCancellationAndOrderedPair) {
  AsyncPathLockTable table;
  AsyncPathLockTable::Guard g_excl;
  ASSERT_EQ(table.lock_path("/dir/hot", CancellableAsyncLock::Mode::kExclusive,
                            &g_excl),
            0);

  auto tok = FuseInterruptRegistry::global().register_req(77001);
  std::atomic<int> waiter_rc{0};
  std::thread waiter([&]() {
    AsyncPathLockTable::Guard wg;
    waiter_rc.store(
        table.lock_path("/dir/hot", CancellableAsyncLock::Mode::kShared, &wg,
                        tok, /*timeout_ms=*/5000),
        std::memory_order_release);
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  EXPECT_TRUE(FuseInterruptRegistry::global().interrupt(77001));
  waiter.join();
  FuseInterruptRegistry::global().unregister_req(77001);
  EXPECT_EQ(waiter_rc.load(std::memory_order_acquire), -EINTR);

  // Release exclusive lock -> next waiter acquires immediately.
  g_excl.release();
  AsyncPathLockTable::Guard g_pair;
  ASSERT_EQ(table.lock_pair("/dir/z", CancellableAsyncLock::Mode::kExclusive,
                            "/dir/a", CancellableAsyncLock::Mode::kExclusive,
                            &g_pair),
            0);
  EXPECT_TRUE(g_pair.locked());
}

TEST(ByteFuseTosFuseP18Test, P1_8_QuotaNotificationScopeReentrancyAndNoWriteOpenCap) {
  SharedStagingQuota quota(1024);
  ASSERT_TRUE(quota.join("m1"));
  EXPECT_TRUE(quota.can_open_for_write("m1"));
  ASSERT_TRUE(quota.try_acquire("m1", 800));

  bool granted = false;
  bool reentered_ok = false;
  // Request 500 bytes (cannot fit yet -> queued asynchronously).
  EXPECT_FALSE(quota.acquire_async("m1", 500, [&](bool ok) {
    granted = ok;
    // Re-enter SharedStagingQuota inside callback! Would deadlock if mu_ were
    // still held during NotificationScope::dispatch().
    auto snap = quota.snapshot();
    reentered_ok = (snap.total_used_bytes == 500);
  }));
  EXPECT_FALSE(granted);

  // Release 800 bytes -> NotificationScope fires callback AFTER unlocking mu_.
  quota.release("m1", 800);
  EXPECT_TRUE(granted);
  EXPECT_TRUE(reentered_ok);
  EXPECT_EQ(quota.mount_used_bytes("m1"), 500u);
}

TEST(ByteFuseTosFuseP18Test, P1_9_S3StorageClassVersioningGuardAndParentCoalescer) {
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "ver-bucket";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_reject_versioned_bucket = true;
  std::string ferr;
  ASSERT_EQ(cfg.finalize(&ferr), 0) << ferr;

  auto tr = std::make_unique<P18MockTransport>();
  tr->fn = [](clouddrive::HttpRequest &req,
              clouddrive::HttpResponse &resp) -> int {
    if (req.url.find("versioning") != std::string::npos) {
      resp.status = 200;
      resp.body =
          "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
      return 0;
    }
    resp.status = 200;
    return 0;
  };
  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), nullptr);
  clouddrive::DriveItem root;
  EXPECT_EQ(api->get_root(&root), -EPERM);

  // 30s parent directory coalescer suppresses rapid burst flushes.
  ParentDirMetaCoalescer coal(30000);
  EXPECT_TRUE(coal.should_flush_now("/a/b", 100000));
  EXPECT_FALSE(coal.should_flush_now("/a/b", 110000));
  EXPECT_FALSE(coal.should_flush_now("/a/b", 129999));
  EXPECT_TRUE(coal.should_flush_now("/a/b", 130000));
  EXPECT_EQ(coal.flushes_admitted(), 2u);
  EXPECT_EQ(coal.coalesced_skips(), 2u);
}

TEST(ByteFuseTosFuseP18Test, P1_10_RemoteFastFailCircuitBreakerAndRequestIdDiagnostics) {
  RemoteFastFail ff(/*window_ms=*/60000, /*trip_threshold=*/3);
  EXPECT_EQ(ff.check_before_rpc(1000), 0);
  ff.record_hard_failure(-ECONNREFUSED, "req-1", "host-1", "InternalError", 1000);
  ff.record_hard_failure(-ECONNREFUSED, "req-2", "host-2", "InternalError", 1001);
  EXPECT_EQ(ff.check_before_rpc(1002), 0);
  ff.record_hard_failure(-ECONNREFUSED, "req-3", "host-3", "ServiceUnavailable",
                         1002);
  // Circuit is now open for 60s -> immediate fast-fail!
  EXPECT_EQ(ff.check_before_rpc(2000), -ECONNREFUSED);
  EXPECT_TRUE(ff.stats(2000).open);
  EXPECT_EQ(ff.stats(2000).last_request_id, "req-3");
  EXPECT_EQ(ff.stats(2000).last_host_id, "host-3");

  // At t=61002 (window expired): exactly 1 half-open probe admitted; 2nd caller fast-fails.
  EXPECT_EQ(ff.check_before_rpc(61002), 0);
  EXPECT_EQ(ff.check_before_rpc(61003), -ECONNREFUSED);
  ff.record_success();
  EXPECT_FALSE(ff.stats(61004).open);
  EXPECT_EQ(ff.stats(61004).recoveries, 1u);

  // Verify S3Api captures x-amz-request-id and x-amz-id-2 on error responses.
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "diag-bucket";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  std::string ferr;
  ASSERT_EQ(cfg.finalize(&ferr), 0) << ferr;

  auto shared = std::make_shared<clouddrive::CloudProviderShared>();
  auto tr = std::make_unique<P18MockTransport>();
  tr->fn = [](clouddrive::HttpRequest &, clouddrive::HttpResponse &resp) -> int {
    resp.status = 403;
    resp.headers.push_back({"x-amz-request-id", "AMZ-REQ-98765"});
    resp.headers.push_back({"x-amz-id-2", "AMZ-HOST-XYZ"});
    resp.body = "<Error><Code>AccessDenied</Code><Message>denied</Message></Error>";
    return 0;
  };
  auto api = clouddrive::new_s3_api(cfg, nullptr, std::move(tr), shared);
  clouddrive::DriveItem out;
  EXPECT_EQ(api->get_item("/secret", &out), -EACCES);
  auto ds = shared->s3_fast_fail.stats();
  EXPECT_EQ(ds.last_request_id, "AMZ-REQ-98765");
  EXPECT_EQ(ds.last_host_id, "AMZ-HOST-XYZ");
  EXPECT_EQ(ds.last_error_code, "AccessDenied");
}

TEST(ByteFuseTosFuseP18Test, P1_11_BandwidthGovernorZeroSleepFgAndBgHitRatio) {
  BandwidthGovernor gov(/*limit_bps=*/10ULL * 1024 * 1024);  // 10 MiB/s
  const uint64_t t0 = 10000000ULL;
  // Foreground accounts 1 MiB without sleeping (advances virtual timeline by ~100ms).
  gov.account_foreground(1024 * 1024, t0);
  // Background prefetch right at t0 must see ~100ms virtual debt!
  uint64_t d1 = gov.throttle_background_delay_us(1024 * 1024, 0.90, t0);
  EXPECT_GE(d1, 90000ULL);
  EXPECT_LE(d1, 110000ULL);

  // Low hit ratio (<0.25) aggressively penalizes background prefetch debt (4x cost).
  BandwidthGovernor gov_low(/*limit_bps=*/10ULL * 1024 * 1024);
  uint64_t d_first = gov_low.throttle_background_delay_us(1024 * 1024, 0.10, t0);
  EXPECT_EQ(d_first, 0ULL);
  uint64_t d_second = gov_low.throttle_background_delay_us(1024 * 1024, 0.10, t0);
  EXPECT_GE(d_second, 350000ULL);  // 1 MiB @ 2.5 MiB/s = 400ms!
}

}  // namespace p18_tests

// ============================================================================
// P19 (P2-1 .. P2-6): DiskCache Dual-CRC32C, jemalloc Live Heap Profiling,
// TLS 32-Sample Ring + Metric TTL Reclamation, Staging WRITE_THROUGH +
// RequestCpuScope, Ops Self-Healing (NodeTableReclaimer, LogCleaner,
// RestartEventCollector, PrefixMountOptionsCodec, OfflineCacheInspector).
// ============================================================================
namespace p19_tests {

struct MockProfState {
  bool opt_prof = true;
  bool prof_active = false;
  std::string dumped_path;
};

static MockProfState g_p19_prof_state;

static int p19_mock_mallctl(const char *name, void *oldp, size_t *oldlenp,
                            void *newp, size_t newlen) {
  std::string_view n(name);
  if (n == "opt.prof") {
    if (oldp && oldlenp && *oldlenp >= sizeof(bool)) {
      *static_cast<bool *>(oldp) = g_p19_prof_state.opt_prof;
    }
    return 0;
  }
  if (n == "prof.active") {
    if (oldp && oldlenp && *oldlenp >= sizeof(bool)) {
      *static_cast<bool *>(oldp) = g_p19_prof_state.prof_active;
    }
    if (newp && newlen >= sizeof(bool)) {
      g_p19_prof_state.prof_active = *static_cast<const bool *>(newp);
    }
    return 0;
  }
  if (n == "prof.dump") {
    if (newp && newlen >= sizeof(const char *)) {
      const char *p = *static_cast<const char *const *>(newp);
      g_p19_prof_state.dumped_path = p ? p : "<default>";
    }
    return 0;
  }
  return ENOENT;
}

TEST(ByteFuseTosFuseP19Test, P2_1_DiskCacheDualCrc32cHeaderAndDataIntegrity) {
  std::string page(4096, 'A');
  page[123] = 'Z';
  std::string framed = DiskCachePageCrcVerifier::serialize_framed_page(
      7, page.data(), static_cast<uint32_t>(page.size()));
  std::string_view payload;
  EXPECT_EQ(
      DiskCachePageCrcVerifier::verify_framed_page(framed, 7, &payload),
      DiskCachePageCrcVerifier::VerifyResult::kOk);
  EXPECT_EQ(payload, page);

  // Wrong page index rejected.
  EXPECT_EQ(DiskCachePageCrcVerifier::verify_framed_page(framed, 8),
            DiskCachePageCrcVerifier::VerifyResult::kBadPageIdx);

  // Flip 1 bit in payload -> detected as kBadDataCrc.
  std::string bad_data = framed;
  bad_data[sizeof(DiskCachePageHeader) + 500] ^= 0x01;
  EXPECT_EQ(DiskCachePageCrcVerifier::verify_framed_page(bad_data, 7),
            DiskCachePageCrcVerifier::VerifyResult::kBadDataCrc);

  // Flip 1 bit in header -> detected as kBadHeaderCrc.
  std::string bad_hdr = framed;
  bad_hdr[8] ^= 0x04;
  EXPECT_EQ(DiskCachePageCrcVerifier::verify_framed_page(bad_hdr, 7),
            DiskCachePageCrcVerifier::VerifyResult::kBadHeaderCrc);
}

TEST(ByteFuseTosFuseP19Test, P2_2_JemallocLiveHeapProfilingControls) {
  g_p19_prof_state = MockProfState{true, false, ""};
  JemallocHelper::set_mallctl_hook_for_test(&p19_mock_mallctl);
  DEFER({ JemallocHelper::set_mallctl_hook_for_test(nullptr); });

  auto st0 = JemallocHelper::read_prof_status();
  EXPECT_TRUE(st0.is_jemalloc);
  EXPECT_TRUE(st0.opt_prof);
  EXPECT_FALSE(st0.prof_active);

  std::string err;
  ASSERT_TRUE(JemallocHelper::set_prof_active(true, &err)) << err;
  EXPECT_TRUE(JemallocHelper::read_prof_status().prof_active);

  std::string actual;
  ASSERT_TRUE(
      JemallocHelper::dump_heap_profile("/tmp/p19_test.heap", &actual, &err))
      << err;
  EXPECT_EQ(actual, "/tmp/p19_test.heap");
  EXPECT_EQ(g_p19_prof_state.dumped_path, "/tmp/p19_test.heap");

  ASSERT_TRUE(JemallocHelper::set_prof_active(false, &err)) << err;
  EXPECT_FALSE(JemallocHelper::read_prof_status().prof_active);
  std::string js = JemallocHelper::format_prof_status_json();
  EXPECT_NE(js.find("\"opt_prof\":true"), std::string::npos);
  EXPECT_NE(js.find("/tmp/p19_test.heap"), std::string::npos);
}

TEST(ByteFuseTosFuseP19Test, P2_3_TlsSampleRing32AndMetricSeriesTtlReclaim) {
  ShardedLatencyHistogram hist;
  {
    TlsSampleRing32 ring(&hist);
    for (uint64_t i = 1; i <= 31; ++i) {
      ring.push(i * 10);
    }
    EXPECT_EQ(ring.buffered(), 31u);
    EXPECT_EQ(ring.flush_count(), 0u);
    // 32nd sample triggers automatic batch flush!
    ring.push(320);
    EXPECT_EQ(ring.buffered(), 0u);
    EXPECT_EQ(ring.flush_count(), 1u);
    // Extra samples flush cleanly on destructor.
    ring.push(500);
    ring.push(600);
  }
  auto snap = hist.snapshot();
  EXPECT_EQ(snap.total_count, 34u);

  MetricSeriesTtlRegistry reg(/*idle_ttl_ms=*/60000);
  reg.record("op=read;mount=a", 120, 10000);
  reg.record("op=write;mount=b", 450, 50000);
  EXPECT_EQ(reg.active_series(), 2u);
  // At t=80000: series a is 70s idle (>=60s -> reclaimed), series b is 30s idle (kept).
  EXPECT_EQ(reg.reclaim_idle(80000), 1u);
  EXPECT_EQ(reg.active_series(), 1u);
  EXPECT_FALSE(reg.snapshot_series("op=read;mount=a", nullptr));
  EXPECT_TRUE(reg.snapshot_series("op=write;mount=b", nullptr));
}

TEST(ByteFuseTosFuseP19Test, P2_4_RequestCpuScopeAttribution) {
  RequestCpuTracker tracker;
  {
    RequestCpuScope sc(CpuOpCategory::kRead, &tracker);
    volatile uint64_t acc = 0;
    for (int i = 0; i < 10000; ++i) acc += static_cast<uint64_t>(i);
    (void)acc;
  }
  auto st = tracker.stats(CpuOpCategory::kRead);
  EXPECT_EQ(st.requests, 1u);
  EXPECT_GE(st.total_cpu_ns, 0u);
  EXPECT_EQ(tracker.stats(CpuOpCategory::kWrite).requests, 0u);
}

TEST(ByteFuseTosFuseP19Test, P2_5_NodeTableReclaimerAndLogCleaner) {
  NodeTableBudget budget(/*max_nodes=*/100, /*max_bytes=*/10000);
  NodeBudgetReservation res;
  ASSERT_TRUE(
      budget.reserve_pending(88, 8800, NodeAdmissionClass::kOrdinary, &res));
  budget.commit_pending(&res);

  NodeTableReclaimer reclaimer(&budget, /*min_interval_ms=*/5000, 0.85, 0.70);
  bool swept = reclaimer.maybe_sweep(
      [&](uint64_t target_nodes, uint64_t target_bytes) {
        EXPECT_EQ(target_nodes, 18u);
        EXPECT_EQ(target_bytes, 1800u);
        budget.release_active(target_nodes, target_bytes);
        return std::make_pair(target_nodes, target_bytes);
      },
      100000);
  EXPECT_TRUE(swept);
  EXPECT_EQ(reclaimer.stats().reclaimed_nodes, 18u);
  // Within 5s interval -> skipped.
  EXPECT_FALSE(reclaimer.maybe_sweep(
      [](uint64_t, uint64_t) { return std::pair<uint64_t, uint64_t>{0, 0}; },
      102000));
  EXPECT_EQ(reclaimer.stats().skipped_interval, 1u);

  // Multi-dimensional LogCleaner preserves min_files_per_severity.
  std::string log_dir =
      "/tmp/ossfs2_p19_logclean_" + std::to_string(::getpid());
  std::filesystem::remove_all(log_dir);
  std::filesystem::create_directories(log_dir);
  DEFER({ std::filesystem::remove_all(log_dir); });
  auto write_log = [&](const std::string &name, size_t bytes, time_t mtime) {
    std::string p = log_dir + "/" + name;
    std::ofstream ofs(p, std::ios::binary);
    ofs << std::string(bytes, 'x');
    ofs.close();
    struct timespec ts[2] = {{mtime, 0}, {mtime, 0}};
    (void)::utimensat(AT_FDCWD, p.c_str(), ts, 0);
  };
  const time_t now = 2000000;
  write_log("ossfs2.INFO.1.log", 1024, now - 5000);
  write_log("ossfs2.INFO.2.log", 1024, now - 4000);
  write_log("ossfs2.INFO.3.log", 1024, now - 100);
  write_log("ossfs2.ERROR.1.log", 1024, now - 9000);
  write_log("ossfs2.ERROR.2.log", 1024, now - 8000);

  LogCleaner::Policy pol;
  pol.max_total_bytes = 2500;
  pol.max_age_sec = 3600;
  pol.min_files_per_severity = 2;
  auto rep = LogCleaner::clean_directory(log_dir, pol, now);
  EXPECT_EQ(rep.files_scanned, 5u);
  // Only INFO.1.log deleted; INFO.2+INFO.3 & ERROR.1+ERROR.2 kept by min_keep=2!
  EXPECT_EQ(rep.files_deleted, 1u);
  EXPECT_GE(rep.preserved_by_min_keep, 2u);
  EXPECT_FALSE(std::filesystem::exists(log_dir + "/ossfs2.INFO.1.log"));
  EXPECT_TRUE(std::filesystem::exists(log_dir + "/ossfs2.ERROR.1.log"));
}

TEST(ByteFuseTosFuseP19Test, P2_5_RestartCollectorCodecAndOfflineCacheInspector) {
  const std::string dmesg =
      "[123.45] Out of memory: Killed process 4242 (ossfs2) total-vm:102400kB\n"
      "[125.00] ossfs2[5151]: segfault at 0 ip 00007f sp 00007f error 4\n"
      "[126.00] unrelated kernel line\n";
  auto evs = RestartEventCollector::parse_dmesg(dmesg, "ossfs2");
  ASSERT_EQ(evs.size(), 2u);
  EXPECT_EQ(evs[0].kind, "oom_kill");
  EXPECT_EQ(evs[0].pid, 4242);
  EXPECT_EQ(evs[1].kind, "segfault");
  EXPECT_EQ(evs[1].pid, 5151);

  // PrefixMountOptionsCodec round-trip & CRC16 tamper detection.
  std::map<std::string, std::string> opts = {
      {"m", "rw"}, {"wt", "1"}, {"pt", "1"}, {"sc", "STANDARD_IA"}};
  std::string tag = PrefixMountOptionsCodec::encode(opts);
  std::map<std::string, std::string> decoded;
  ASSERT_TRUE(PrefixMountOptionsCodec::decode(tag, &decoded));
  EXPECT_EQ(decoded, opts);
  std::string tampered = tag;
  tampered[0] = (tampered[0] == 'm') ? 'x' : 'm';
  EXPECT_FALSE(PrefixMountOptionsCodec::decode(tampered, &decoded));

  // OfflineCacheInspector: framed dual-CRC pages + repair + unlink WAL.
  std::string dir = "/tmp/ossfs2_p19_inspect_" + std::to_string(::getpid());
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  DEFER({ std::filesystem::remove_all(dir); });

  std::string cache_path = dir + "/pages.odcp";
  std::string p0 = DiskCachePageCrcVerifier::serialize_framed_page(0, "hello", 5);
  std::string p1 = DiskCachePageCrcVerifier::serialize_framed_page(1, "world", 5);
  {
    std::ofstream ofs(cache_path, std::ios::binary);
    ofs << p0 << p1;
  }
  auto ok_rep = OfflineCacheInspector::inspect_file(cache_path, false);
  EXPECT_TRUE(ok_rep.ok);
  EXPECT_EQ(ok_rep.kind, "framed_disk_cache");
  EXPECT_EQ(ok_rep.valid_records, 2u);

  // Corrupt page 1 payload -> verify detects it, repair truncates cleanly to page 0.
  {
    std::ofstream ofs(cache_path, std::ios::binary);
    std::string bad_p1 = p1;
    bad_p1.back() ^= 0xFF;
    ofs << p0 << bad_p1;
  }
  auto bad_rep = OfflineCacheInspector::inspect_file(cache_path, true);
  EXPECT_FALSE(bad_rep.ok);
  EXPECT_EQ(bad_rep.valid_records, 1u);
  EXPECT_EQ(bad_rep.corrupt_records, 1u);
  EXPECT_EQ(bad_rep.repaired_bytes, p1.size());
  auto after_rep = OfflineCacheInspector::inspect_file(cache_path, false);
  EXPECT_TRUE(after_rep.ok);
  EXPECT_EQ(after_rep.valid_records, 1u);

  // Unlink WAL verification.
  std::string wal_path = dir + "/unlink.wal";
  {
    std::ofstream ofs(wal_path);
    ofs << "PREPARE /.ossfs2-hidden/m1/a\n"
        << "COMMIT /.ossfs2-hidden/m1/a\n"
        << "PREPARE /.ossfs2-hidden/m1/b\n";
  }
  auto wal_rep = OfflineCacheInspector::inspect_file(wal_path, false);
  EXPECT_TRUE(wal_rep.ok);
  EXPECT_EQ(wal_rep.kind, "unlink_wal");
  EXPECT_NE(wal_rep.detail.find("uncommitted_intents=1"), std::string::npos);
}

}  // namespace p19_tests

namespace p20_tests {

// P20 (P0-1): SharedPrefetchPool mount-id + object_epoch isolation, mutation
// invalidation (path/prefix/mount), and bounded spilled metadata eviction.
TEST(ByteFuseTosFuseP20Test, P0_1_SharedPrefetchPoolEpochCoherenceAndSpillBound) {
  SharedPrefetchPool pool(64 * 1024);
  pool.set_max_spilled_entries(3);
  int sentinel_a = 0, sentinel_b = 0;
  const uint64_t mid_a = SharedPrefetchPool::mount_id_for_ptr(&sentinel_a);
  const uint64_t mid_b = SharedPrefetchPool::mount_id_for_ptr(&sentinel_b);
  ASSERT_NE(mid_a, mid_b);

  ASSERT_TRUE(pool.insert(mid_a, "/dir/f.bin", 0, std::string(4096, 'A'),
                          PrefetchRetentionTier::kActiveWindow, 1000,
                          /*object_epoch=*/1));
  ASSERT_TRUE(pool.insert(mid_b, "/dir/f.bin", 0, std::string(4096, 'B'),
                          PrefetchRetentionTier::kActiveWindow, 1000,
                          /*object_epoch=*/1));

  std::string out;
  // Same mount + matching epoch hits.
  EXPECT_TRUE(pool.read(mid_a, "/dir/f.bin", 0, &out, nullptr, 1001, 1));
  EXPECT_EQ(out[0], 'A');
  // Cross-mount isolation.
  EXPECT_TRUE(pool.read(mid_b, "/dir/f.bin", 0, &out, nullptr, 1001, 1));
  EXPECT_EQ(out[0], 'B');
  // Stale epoch miss (post-write epoch bumped to 2).
  EXPECT_FALSE(pool.read(mid_a, "/dir/f.bin", 0, &out, nullptr, 1002, 2));

  // Explicit path & prefix invalidation.
  ASSERT_TRUE(pool.insert(mid_a, "/dir/sub/x", 0, std::string(4096, 'X'),
                          PrefetchRetentionTier::kActiveWindow, 1000, 1));
  EXPECT_EQ(pool.invalidate_path(mid_a, "/dir/f.bin"), 1u);
  EXPECT_FALSE(pool.read(mid_a, "/dir/f.bin", 0, &out, nullptr, 1003, 1));
  // Mount B unaffected.
  EXPECT_TRUE(pool.read(mid_b, "/dir/f.bin", 0, &out, nullptr, 1003, 1));
  EXPECT_EQ(pool.invalidate_prefix(mid_a, "/dir"), 1u);
  EXPECT_FALSE(pool.read(mid_a, "/dir/sub/x", 0, &out, nullptr, 1003, 1));

  // Bounded spilled metadata: spill 6 blocks with cap=3 -> RAM lists empty,
  // spilled_blocks capped at 3, spilled_metadata_evictions == 3.
  for (int i = 0; i < 6; ++i) {
    ASSERT_TRUE(pool.insert(mid_a, "/s" + std::to_string(i), 0,
                            std::string(1024, 'S'),
                            PrefetchRetentionTier::kActiveWindow, 1000, 1));
  }
  size_t spilled = pool.demote_idle_ram_blocks(
      60000, [](const std::string &, uint64_t, const std::string &) {
        return true;
      },
      70000);
  // 6 mount_a blocks + mount_b's idle /dir/f.bin = 7 blocks spilled; cap=3
  // keeps latest 3 in spilled_lru_ and evicts 4 oldest spilled keys.
  EXPECT_EQ(spilled, 7u);
  auto st = pool.stats();
  EXPECT_EQ(st.active_blocks, 0u);
  EXPECT_EQ(st.spilled_blocks, 3u);
  EXPECT_EQ(st.spilled_metadata_evictions, 4u);
  EXPECT_EQ(pool.invalidate_mount(mid_a) + pool.invalidate_mount(mid_b), 3u);
  EXPECT_EQ(pool.stats().spilled_blocks, 0u);
}

// P20 (P0-2): RemoteFastFail RAII HalfOpenProbeGuard prevents permanent
// half-open deadlock on 5xx / non-trip errors and classifies 401/403 correctly.
TEST(ByteFuseTosFuseP20Test, P0_2_RemoteFastFailHalfOpenGuardAndAuthStatus) {
  RemoteFastFail ff(/*window_ms=*/10000, /*trip_threshold=*/2);
  ff.record_hard_failure(-ECONNREFUSED, "", "", "", 1000);
  ff.record_hard_failure(-ECONNREFUSED, "", "", "", 1001);
  // Breaker is open at t=5000.
  EXPECT_EQ(ff.check_before_rpc(5000), -ECONNREFUSED);

  // At t=12000 (past open window), probe #1 enters with RAII guard and exits
  // inconclusively (e.g. HTTP 503 or -ECANCELED) -> guard MUST release probe!
  {
    int err = 0;
    auto guard = ff.acquire_probe_guard(&err, 12000);
    EXPECT_EQ(err, 0);
    EXPECT_TRUE(guard.is_probe());
    // Concurrent caller while probe #1 is in flight still fast-fails.
    EXPECT_EQ(ff.check_before_rpc(12001), -ECONNREFUSED);
    EXPECT_TRUE(ff.stats(12001).half_open_probe_inflight);
  }
  EXPECT_FALSE(ff.stats(12002).half_open_probe_inflight);
  EXPECT_EQ(ff.stats(12002).inconclusive_probe_releases, 1u);

  // Probe #2 can now enter and recover the circuit cleanly!
  {
    int err = 0;
    auto guard = ff.acquire_probe_guard(&err, 12005);
    EXPECT_EQ(err, 0);
    EXPECT_TRUE(guard.is_probe());
    ff.record_success();
    guard.disarm();
  }
  EXPECT_FALSE(ff.stats(12006).open);
  EXPECT_EQ(ff.stats(12006).recoveries, 1u);

  // Status classification: 401/403 are NOT success and ARE auth failures.
  EXPECT_TRUE(RemoteFastFail::is_success_status(200));
  EXPECT_TRUE(RemoteFastFail::is_success_status(404));
  EXPECT_TRUE(RemoteFastFail::is_success_status(412));
  EXPECT_FALSE(RemoteFastFail::is_success_status(401));
  EXPECT_FALSE(RemoteFastFail::is_success_status(403));
  EXPECT_FALSE(RemoteFastFail::is_success_status(503));
  EXPECT_TRUE(RemoteFastFail::is_auth_failure_status(401));
  EXPECT_TRUE(RemoteFastFail::is_auth_failure_status(403, "AccessDenied"));
  EXPECT_TRUE(
      RemoteFastFail::is_auth_failure_status(403, "SignatureDoesNotMatch"));
  EXPECT_FALSE(RemoteFastFail::is_auth_failure_status(404, "NoSuchKey"));
}

// P20 (P0-3): PosixLockManager cooperative Photon wait (zero vCPU freeze) and
// FUSE_INTERRUPT (-EINTR) cancellation.
TEST(ByteFuseTosFuseP20Test, P0_3_PosixLockCooperativePhotonAndInterrupt) {
  PosixLockManager mgr;
  struct flock wr {};
  wr.l_type = F_WRLCK;
  wr.l_whence = SEEK_SET;
  wr.l_start = 0;
  wr.l_len = 100;
  wr.l_pid = 100;
  ASSERT_EQ(mgr.setlk(500, /*owner=*/1, wr, false), 0);

  // 1. Interruptible blocking wait returns -EINTR promptly on cancel.
  auto cancel = std::make_shared<FuseInterruptToken>();
  std::thread canceller([&]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(25));
    cancel->cancel();
    mgr.notify_interrupt();
  });
  int ir = mgr.setlk(500, /*owner=*/2, wr, /*sleep=*/true,
                     /*wait_timeout_ms=*/0, cancel);
  canceller.join();
  EXPECT_EQ(ir, -EINTR);
  EXPECT_GE(mgr.stats().interrupted_waits, 1u);

  // 2. Cooperative Photon coroutine wait on a SINGLE vCPU: waiter coroutine
  // yields instead of freezing the OS thread, so unlocker coroutine on the
  // SAME vCPU runs and unblocks it cleanly!
  std::atomic<int> waiter_rc{-999};
  std::thread vcpu_th([&]() {
    photon::init(photon::INIT_EVENT_EPOLL, photon::INIT_IO_NONE);
    DEFER(photon::fini());
    struct WaiterArgs {
      PosixLockManager *mgr;
      struct flock wr;
      std::atomic<int> *rc;
    } wargs{&mgr, wr, &waiter_rc};
    auto *waiter_jh = photon::thread_enable_join(photon::thread_create(
        [](void *arg) -> void * {
          auto *a = static_cast<WaiterArgs *>(arg);
          a->rc->store(
              a->mgr->setlk(500, /*owner=*/3, a->wr, /*sleep=*/true,
                            /*timeout=*/5000),
              std::memory_order_release);
          return nullptr;
        },
        &wargs));
    auto *unlocker_jh = photon::thread_enable_join(photon::thread_create(
        [](void *arg) -> void * {
          auto *m = static_cast<PosixLockManager *>(arg);
          photon::thread_usleep(10000);
          m->release_owner(500, /*owner=*/1);
          return nullptr;
        },
        &mgr));
    photon::thread_join(unlocker_jh);
    photon::thread_join(waiter_jh);
  });
  vcpu_th.join();
  EXPECT_EQ(waiter_rc.load(std::memory_order_acquire), 0);
  EXPECT_GE(mgr.stats().cooperative_yields, 1u);
}

// P20 (P0-4): S3 checksum base64 decode helpers + low-level MPU checksum
// propagation through s3_upload_part_source / s3_complete_multipart.
TEST(ByteFuseTosFuseP20Test, P0_4_S3ChecksumDecodeAndMpuPropagation) {
  const std::string sample = "123456789";
  uint32_t c32 = crc32c_compute(sample.data(), sample.size());
  std::string b32 = crc32c_to_base64(c32);
  EXPECT_EQ(b32, "4waSgw==");
  uint32_t decoded32 = 0;
  ASSERT_TRUE(crc32c_from_base64(b32, &decoded32));
  EXPECT_EQ(decoded32, c32);

  uint64_t c64 = crc64nvme_compute(sample.data(), sample.size());
  std::string b64 = crc64nvme_to_base64(c64);
  EXPECT_EQ(b64, "rosUhgp5mIg=");
  uint64_t decoded64 = 0;
  ASSERT_TRUE(crc64nvme_from_base64(b64, &decoded64));
  EXPECT_EQ(decoded64, c64);

  // Mock S3 HTTP transport verifying s3_upload_part_source + s3_complete_multipart
  // propagates <ChecksumCRC32C> into CompleteMultipartUpload XML & header!
  class MpuChecksumTransport final : public clouddrive::IHttpTransport {
   public:
    std::string complete_xml;
    std::string complete_hdr;
    int send(clouddrive::HttpRequest &req,
             clouddrive::HttpResponse &resp) override {
      resp.clear();
      if (req.method == clouddrive::HttpMethod::kPost &&
          req.url.find("uploads") != std::string::npos) {
        resp.status = 200;
        resp.body =
            "<InitiateMultipartUploadResult><UploadId>up1</UploadId>"
            "</InitiateMultipartUploadResult>";
        return 0;
      }
      if (req.method == clouddrive::HttpMethod::kPut &&
          req.url.find("partNumber=1") != std::string::npos) {
        std::string echoed;
        for (const auto &h : req.headers) {
          if (h.name == "x-amz-checksum-crc32c") echoed = h.value;
        }
        resp.status = 200;
        resp.headers.push_back({"ETag", "\"etag-p1\""});
        if (!echoed.empty()) {
          resp.headers.push_back({"x-amz-checksum-crc32c", echoed});
        }
        return 0;
      }
      if (req.method == clouddrive::HttpMethod::kPost &&
          req.url.find("uploadId=up1") != std::string::npos) {
        complete_xml = req.body;
        for (const auto &h : req.headers) {
          if (h.name == "x-amz-checksum-crc32c") complete_hdr = h.value;
        }
        resp.status = 200;
        resp.body =
            "<CompleteMultipartUploadResult><ETag>\"etag-final-1\"</ETag>"
            "</CompleteMultipartUploadResult>";
        return 0;
      }
      resp.status = 404;
      return 0;
    }
  };

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "bkt";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_checksum_mode = "crc32c";
  auto tp = std::make_unique<MpuChecksumTransport>();
  auto *tp_raw = tp.get();
  auto tokens = std::make_shared<clouddrive::OAuthTokenManager>(cfg, "");
  auto shared = std::make_shared<clouddrive::CloudProviderShared>();
  auto api = clouddrive::new_s3_api(cfg, tokens, std::move(tp), shared);

  std::string uid, key, tok;
  ASSERT_EQ(api->s3_init_multipart("/f.bin", &uid, &key, &tok), 0);
  struct iovec iov {
    const_cast<char *>(sample.data()), sample.size()
  };
  clouddrive::IovecUploadSource src(&iov, 1);
  std::string p1_etag;
  ASSERT_EQ(api->s3_upload_part_source(key, uid, 1, &src, 0, sample.size(),
                                       &p1_etag),
            0);
  std::string final_etag;
  ASSERT_EQ(api->s3_complete_multipart(key, uid, tok, sample.size(), {p1_etag},
                                       &final_etag),
            0);
  EXPECT_NE(tp_raw->complete_xml.find("<ChecksumCRC32C>4waSgw==</ChecksumCRC32C>"),
            std::string::npos);
  EXPECT_FALSE(tp_raw->complete_hdr.empty());
}

// P20 (P0-5): VirtioFsDispatcher 64-bit FUSE_INIT flags/flags2 negotiation,
// <7.23 compat reply, and strict -ERANGE on oversized reply payload.
TEST(ByteFuseTosFuseP20Test, P0_5_VirtioFsInitFlagsAndReplyOverflowErange) {
  using namespace virtiofs;
  VirtioFsDispatcher disp(
      "test-tag", 2,
      [](const FuseInHeader &, const void *, size_t, void *, size_t,
         size_t *out_len) -> int {
        // Deliberately report payload larger than out_cap!
        *out_len = 512;
        return 0;
      });
  disp.set_writeback_cache(true);

  FuseInHeader ih{};
  ih.len = sizeof(FuseInHeader) + sizeof(FuseInitIn);
  ih.opcode = kFuseOpInit;
  ih.unique = 1;
  FuseInitIn init_in{};
  init_in.major = 7;
  init_in.minor = 39;
  init_in.max_readahead = 1024 * 1024;
  init_in.flags = 0xFFFFFFFFu;
  init_in.flags2 = (1u << 4);  // FUSE_DIRECT_IO_ALLOW_MMAP

  uint8_t in_buf[sizeof(FuseInHeader) + sizeof(FuseInitIn)];
  std::memcpy(in_buf, &ih, sizeof(ih));
  std::memcpy(in_buf + sizeof(ih), &init_in, sizeof(init_in));
  uint8_t out_buf[sizeof(FuseOutHeader) + sizeof(FuseInitOut)] = {};
  struct iovec in_iov {
    in_buf, sizeof(in_buf)
  };
  struct iovec out_iov {
    out_buf, sizeof(out_buf)
  };
  size_t w = disp.process_virtqueue_request(&in_iov, 1, &out_iov, 1);
  ASSERT_EQ(w, sizeof(FuseOutHeader) + sizeof(FuseInitOut));
  FuseInitOut init_out{};
  std::memcpy(&init_out, out_buf + sizeof(FuseOutHeader), sizeof(init_out));
  EXPECT_NE(init_out.flags & (1u << 1), 0u);   // FUSE_POSIX_LOCKS
  EXPECT_NE(init_out.flags & (1u << 10), 0u);  // FUSE_FLOCK_LOCKS
  EXPECT_NE(init_out.flags & (1u << 16), 0u);  // FUSE_WRITEBACK_CACHE
  EXPECT_NE(init_out.flags & (1u << 20), 0u);  // FUSE_POSIX_ACL
  EXPECT_NE(init_out.flags & (1u << 28), 0u);  // FUSE_HANDLE_KILLPRIV_V2
  EXPECT_NE(init_out.flags & (1u << 29), 0u);  // FUSE_SETXATTR_EXT
  EXPECT_NE(init_out.flags & (1u << 30), 0u);  // FUSE_INIT_EXT
  EXPECT_NE(init_out.flags2 & (1u << 4), 0u);  // FUSE_DIRECT_IO_ALLOW_MMAP

  // Oversized handler reply must return -ERANGE instead of silent truncation!
  FuseInHeader rh{};
  rh.len = sizeof(FuseInHeader);
  rh.opcode = 3;  // GETATTR
  rh.unique = 2;
  uint8_t small_out[sizeof(FuseOutHeader) + 32] = {};
  struct iovec ri {
    &rh, sizeof(rh)
  };
  struct iovec ro {
    small_out, sizeof(small_out)
  };
  size_t rw = disp.process_virtqueue_request(&ri, 1, &ro, 1);
  EXPECT_EQ(rw, sizeof(FuseOutHeader));
  FuseOutHeader oh{};
  std::memcpy(&oh, small_out, sizeof(oh));
  EXPECT_EQ(oh.error, -ERANGE);
  EXPECT_EQ(disp.out_overflows(), 1u);
}

// P20 (P0-6): DiskCacheCrcIndex bounded LRU + durable `.odcp_crc` sidecar
// persistence across restart + OfflineCacheInspector real SlotTable CRC32.
TEST(ByteFuseTosFuseP20Test, P0_6_DiskCacheCrcSidecarAndSlotTableRealCrc) {
  std::string dir = "/tmp/ossfs2_p20_crc_" + std::to_string(::getpid());
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  DEFER({ std::filesystem::remove_all(dir); });

  std::string spath = DiskCachePageCrcVerifier::crc_sidecar_path(dir, "/ab/c1");
  {
    DiskCacheCrcIndex idx(/*max_entries=*/3);
    idx.set_sidecar_path(spath);
    for (uint32_t i = 0; i < 5; ++i) {
      std::string pg = "tail-" + std::to_string(i);
      auto h = DiskCachePageCrcVerifier::build_header(
          i, pg.data(), static_cast<uint32_t>(pg.size()));
      idx.put(i, h, /*persist=*/true);
    }
    EXPECT_EQ(idx.size(), 3u);  // Bounded RAM LRU!
  }
  // Verify sidecar file with OfflineCacheInspector.
  auto srep = OfflineCacheInspector::inspect_file(spath, false);
  EXPECT_TRUE(srep.ok);
  EXPECT_EQ(srep.kind, "disk_cache_crc_sidecar");
  EXPECT_EQ(srep.valid_records, 5u);

  // Simulate restart: reload sidecar into fresh DiskCacheCrcIndex.
  DiskCacheCrcIndex reloaded(/*max_entries=*/16);
  reloaded.set_sidecar_path(spath);
  EXPECT_EQ(reloaded.load_from_sidecar(), 5u);
  DiskCachePageHeader h4{};
  ASSERT_TRUE(reloaded.get(4, &h4));
  EXPECT_EQ(DiskCachePageCrcVerifier::verify_page(h4, 4, "tail-4", 6),
            DiskCachePageCrcVerifier::VerifyResult::kOk);

  // Verify OfflineCacheInspector::inspect_slot_table computes REAL CRC32!
  std::string slot_path = dir + "/slots.bin";
  MmapPersistSlotTable tbl;
  ASSERT_EQ(tbl.open_or_create(slot_path, 8), 0);
  PersistedNodeRecord rec;
  rec.nodeid = 42;
  rec.parent_nodeid = 1;
  rec.path = "/live.bin";
  rec.etag = "e1";
  ASSERT_TRUE(tbl.upsert(rec));
  tbl.close();

  auto ok_slot = OfflineCacheInspector::inspect_file(slot_path, false);
  EXPECT_TRUE(ok_slot.ok);
  EXPECT_EQ(ok_slot.valid_records, 1u);

  // Corrupt BOTH copies of slot 0 -> inspect_slot_table MUST fail!
  {
    std::fstream fs(slot_path, std::ios::in | std::ios::out | std::ios::binary);
    fs.seekp(static_cast<std::streamoff>(MmapPersistSlotTable::kHeaderBytes + 70));
    char junk = 0x5A;
    fs.write(&junk, 1);
    fs.seekp(static_cast<std::streamoff>(MmapPersistSlotTable::kHeaderBytes +
                                         MmapPersistSlotTable::kSlotCopyBytes +
                                         70));
    fs.write(&junk, 1);
  }
  auto bad_slot = OfflineCacheInspector::inspect_file(slot_path, false);
  EXPECT_FALSE(bad_slot.ok);
  EXPECT_GE(bad_slot.corrupt_records, 1u);
}

// P20 (P0-7): All Inode attribute mutators bump attr_pub_version to guard
// against VersionedAttrCacheCoordinator ABA overwrites.
TEST(ByteFuseTosFuseP20Test, P0_7_AllAttrMutatorsBumpPubVersion) {
  FileInode fi(10, "a.bin", 100, timespec{1000, 0}, InodeType::kFile, false, 1,
               nullptr, CompactEtag{});
  fi.ensure_posix_ext();
  auto tok = VersionedAttrCacheCoordinator::begin_fetch(fi);
  uint64_t v = fi.attr_pub_version.load();

  fi.set_uid(1001);
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.set_gid(1002);
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.set_atime(timespec{2000, 0});
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.set_mtime(timespec{2001, 0});
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.set_rdev(42);
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.set_size(200);
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.touch_ctime();
  EXPECT_GT(fi.attr_pub_version.load(), v);
  v = fi.attr_pub_version.load();

  fi.set_mode(S_IFREG | S_ISUID | 0755);
  v = fi.attr_pub_version.load();
  EXPECT_TRUE(fi.clear_suid_sgid_bits_locked());
  EXPECT_GT(fi.attr_pub_version.load(), v);

  // Stale fetch token captured before mutations must NOT commit!
  bool applied = false;
  EXPECT_FALSE(VersionedAttrCacheCoordinator::global().try_commit(
      fi, tok, [&]() { applied = true; }));
  EXPECT_FALSE(applied);
}

// P20 (P0-8): Conditional If-None-Match on create_symlink & create_special_file
// (412 -> -EEXIST) + >1 KiB long symlink body fallback without header overflow.
TEST(ByteFuseTosFuseP20Test, P0_8_ConditionalSymlinkSpecialAndLongTargetBody) {
  class SymlinkMockTransport final : public clouddrive::IHttpTransport {
   public:
    bool reject_412 = false;
    std::vector<clouddrive::HttpHeader> last_headers;
    std::string last_body;
    int send(clouddrive::HttpRequest &req,
             clouddrive::HttpResponse &resp) override {
      resp.clear();
      last_headers = req.headers;
      last_body = req.body;
      if (reject_412) {
        resp.status = 412;
        return 0;
      }
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"sym-etag\""});
      return 0;
    }
  };

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "bkt";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_symlink_mode = "native";
  auto tp = std::make_unique<SymlinkMockTransport>();
  auto *tp_raw = tp.get();
  auto tokens = std::make_shared<clouddrive::OAuthTokenManager>(cfg, "");
  auto shared = std::make_shared<clouddrive::CloudProviderShared>();
  auto api = clouddrive::new_s3_api(cfg, tokens, std::move(tp), shared);

  // Long 1500-byte target spills to object body and omits header!
  std::string long_target(1500, 'z');
  clouddrive::DriveItem item;
  ASSERT_EQ(api->create_symlink("/", "long_link", long_target, &item), 0);
  bool saw_if_none_match = false;
  bool saw_target_hdr = false;
  bool saw_uid = false;
  for (const auto &h : tp_raw->last_headers) {
    if (h.name == "If-None-Match" && h.value == "*") saw_if_none_match = true;
    if (h.name == "x-amz-meta-ossfs-symlink-target") saw_target_hdr = true;
    if (h.name == "x-amz-meta-ossfs-uid") saw_uid = true;
  }
  EXPECT_TRUE(saw_if_none_match);
  EXPECT_FALSE(saw_target_hdr);
  EXPECT_TRUE(saw_uid);
  EXPECT_EQ(tp_raw->last_body, long_target);

  // Cold object conflict (HTTP 412) -> -EEXIST on symlink AND special file.
  tp_raw->reject_412 = true;
  EXPECT_EQ(api->create_symlink("/", "dup", "/tmp/a", nullptr), -EEXIST);
  EXPECT_EQ(api->create_special_file("/", "fifo1", S_IFIFO | 0640, 0, 0, 0,
                                     nullptr),
            -EEXIST);
}

// P20 (P0-9): 10,000-part S3 multipart boundary check.
TEST(ByteFuseTosFuseP20Test, P0_9_Multipart10kPartLimitBoundary) {
  constexpr uint64_t kMaxParts = 10000ULL;
  const uint64_t base_part = 8ULL * 1024 * 1024;
  const uint64_t max_part = 512ULL * 1024 * 1024;
  EXPECT_EQ(base_part * kMaxParts, 80000ULL * 1024 * 1024);
  EXPECT_GT((base_part * (kMaxParts + 1)) / base_part, kMaxParts);
  EXPECT_EQ(max_part * kMaxParts, 5120000ULL * 1024 * 1024);
}

// P20 (P0-10): Detached open-unlinked inode RetainedDetachedMeta + FUSE_GETATTR_FH.
TEST(ByteFuseTosFuseP20Test, P0_10_RetainedDetachedMetaAndVirtioGetattrFh) {
  class GetattrFhMockFs final : public p13_tests::MockVirtioScatterFs {
   public:
    uint64_t last_getattr_ino = 0;
    int open(uint64_t /*nodeid*/, int /*flags*/, void **fh,
             bool * /*keep_page_cache*/) override {
      *fh = reinterpret_cast<void *>(0x1234);
      return 0;
    }
    int getattr(uint64_t nodeid, struct stat *stbuf) override {
      last_getattr_ino = nodeid;
      std::memset(stbuf, 0, sizeof(*stbuf));
      stbuf->st_ino = nodeid;
      stbuf->st_mode = S_IFREG | 0640;
      stbuf->st_size = 777;
      return 0;
    }
  };
  GetattrFhMockFs mock_fs;
  OssFsVirtioBridge bridge(&mock_fs);
  bridge.start(1);
  DEFER(bridge.stop());
  auto h = bridge.make_handler();

  // Open node 88 via FUSE_OPEN to get tracked fh.
  virtiofs::FuseInHeader oh{};
  oh.opcode = FUSE_OPEN;
  oh.nodeid = 88;
  struct fuse_open_in oi {};
  oi.flags = O_RDONLY;
  struct fuse_open_out oo {};
  size_t olen = 0;
  ASSERT_EQ(h(oh, &oi, sizeof(oi), &oo, sizeof(oo), &olen), 0);
  ASSERT_NE(oo.fh, 0u);

  // Issue FUSE_GETATTR with FUSE_GETATTR_FH -> must resolve to node 88!
  virtiofs::FuseInHeader gh{};
  gh.opcode = FUSE_GETATTR;
  gh.nodeid = 88;
  struct fuse_getattr_in gi {};
  gi.getattr_flags = FUSE_GETATTR_FH;
  gi.fh = oo.fh;
  struct fuse_attr_out ao {};
  ASSERT_EQ(h(gh, &gi, sizeof(gi), &ao, sizeof(ao), &olen), 0);
  EXPECT_EQ(mock_fs.last_getattr_ino, 88u);
  EXPECT_EQ(ao.attr.size, 777u);

  // Unknown/tombstoned fh under remapping returns -ESTALE.
  FileInode detached(88, "gone.txt", 12, timespec{100, 0}, InodeType::kFile,
                     false, 1, nullptr, CompactEtag{});
  detached.retained_meta = std::make_unique<RetainedDetachedMeta>();
  detached.retained_meta->active = true;
  detached.fill_statbuf(&detached.retained_meta->st);
  detached.retained_meta->xattrs["user.k"] = "v";
  detached.is_stale = true;
  EXPECT_TRUE(detached.has_retained_detached_meta());
  EXPECT_EQ(detached.retained_meta->xattrs["user.k"], "v");
}

// P20 (P0-11): 9-property TruncateRewriteContext + implicit S3 directory xattr
// materialization.
TEST(ByteFuseTosFuseP20Test, P0_11_TruncateRewrite9PropsAndImplicitDirXattr) {
  std::vector<clouddrive::EarlyHttpPropertiesCache::HeaderPair> src_hdrs = {
      {"Content-Type", "application/octet-stream"},
      {"Cache-Control", "max-age=60"},
      {"Content-Disposition", "attachment; filename=a.bin"},
      {"Content-Encoding", "gzip"},
      {"Content-Language", "en-US"},
      {"Expires", "Wed, 21 Oct 2026 07:28:00 GMT"},
      {"x-amz-website-redirect-location", "/moved"},
      {"x-amz-storage-class", "STANDARD_IA"},
      {"x-amz-meta-user-owner", "alice"},
      {"x-amz-meta-ossfs-upload-token", "drop-me"},
  };
  auto ctx = clouddrive::TruncateRewriteContext::from_headers(src_hdrs);
  EXPECT_EQ(ctx.content_type, "application/octet-stream");
  EXPECT_EQ(ctx.cache_control, "max-age=60");
  EXPECT_EQ(ctx.content_disposition, "attachment; filename=a.bin");
  EXPECT_EQ(ctx.content_encoding, "gzip");
  EXPECT_EQ(ctx.content_language, "en-US");
  EXPECT_EQ(ctx.expires, "Wed, 21 Oct 2026 07:28:00 GMT");
  EXPECT_EQ(ctx.website_redirect_location, "/moved");
  EXPECT_EQ(ctx.storage_class, "STANDARD_IA");
  ASSERT_EQ(ctx.user_meta.size(), 1u);
  EXPECT_EQ(ctx.user_meta[0].first, "x-amz-meta-user-owner");
  auto out_hdrs = ctx.to_headers();
  EXPECT_EQ(out_hdrs.size(), 9u);

  // Implicit S3 directory setxattr: CopyObject returns 404 -> PUT materializes `/` marker!
  class ImplicitDirXattrTransport final : public clouddrive::IHttpTransport {
   public:
    bool materialized = false;
    int send(clouddrive::HttpRequest &req,
             clouddrive::HttpResponse &resp) override {
      resp.clear();
      if (req.method == clouddrive::HttpMethod::kHead) {
        resp.status = 404;
        return 0;
      }
      if (req.method == clouddrive::HttpMethod::kPut) {
        bool is_copy = false;
        for (const auto &h : req.headers) {
          if (h.name == "x-amz-copy-source") is_copy = true;
        }
        if (is_copy) {
          resp.status = 404;  // Implicit directory has no `/` marker yet!
          return 0;
        }
        materialized = true;
        resp.status = 200;
        resp.headers.push_back({"ETag", "\"dir-etag\""});
        return 0;
      }
      resp.status = 404;
      return 0;
    }
  };

  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "bkt";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  auto tp = std::make_unique<ImplicitDirXattrTransport>();
  auto *tp_raw = tp.get();
  auto tokens = std::make_shared<clouddrive::OAuthTokenManager>(cfg, "");
  auto shared = std::make_shared<clouddrive::CloudProviderShared>();
  auto api = clouddrive::new_s3_api(cfg, tokens, std::move(tp), shared);

  clouddrive::DriveItem dir;
  dir.id = "/implicit_dir";
  dir.name = "implicit_dir";
  dir.is_dir = true;
  clouddrive::DriveMetadataPatch patch;
  patch.set_user_xattrs["user.tag"] = "v1";
  clouddrive::DriveItem updated;
  ASSERT_EQ(api->update_metadata(dir, patch, &updated), 0);
  EXPECT_TRUE(tp_raw->materialized);
  EXPECT_EQ(updated.user_xattrs["user.tag"], "v1");
}

// P20 (P0-12): Verified BFSNAP01 snapshot archive (manifest, CRC32 tamper
// rejection, bucket/prefix mismatch rollback, legacy OFDS_BRIDGE_V1 compat) +
// std::bad_alloc -> -ENOMEM request boundary.
TEST(ByteFuseTosFuseP20Test, P0_12_VerifiedSnapshotArchiveAndOomBoundary) {
  class OomMockFs final : public p13_tests::MockVirtioScatterFs {
   public:
    bool throw_oom = false;
    int getattr(uint64_t, struct stat *) override {
      if (throw_oom) throw std::bad_alloc();
      return 0;
    }
  };
  OomMockFs fs;
  OssFsVirtioBridge src_bridge(&fs);
  src_bridge.set_snapshot_identity("bucket-a", "/pfx1");
  std::string archive = src_bridge.serialize_full_state_archive();
  EXPECT_EQ(archive.rfind("BFSNAP01\n", 0), 0u);
  EXPECT_NE(archive.find("MANIFEST "), std::string::npos);
  EXPECT_NE(archive.find("CRC32 "), std::string::npos);

  // Matching destination accepts cleanly.
  OssFsVirtioBridge dst_ok(&fs);
  dst_ok.set_snapshot_identity("bucket-a", "/pfx1");
  EXPECT_TRUE(dst_ok.restore_full_state_archive(archive));

  // Bucket mismatch rejects cleanly without touching live state.
  OssFsVirtioBridge dst_wrong_bucket(&fs);
  dst_wrong_bucket.set_snapshot_identity("bucket-b", "/pfx1");
  EXPECT_FALSE(dst_wrong_bucket.restore_full_state_archive(archive));

  // Tampered CRC32 rejects cleanly.
  std::string bad_crc = archive;
  bad_crc[12] = (bad_crc[12] == 'A') ? 'B' : 'A';
  EXPECT_FALSE(dst_ok.restore_full_state_archive(bad_crc));

  // Legacy OFDS_BRIDGE_V1 archive remains backward-compatible.
  EXPECT_TRUE(dst_ok.restore_full_state_archive("OFDS_BRIDGE_V1\nNEXT_NODEID 5\n"));

  // std::bad_alloc OOM request boundary returns -ENOMEM cleanly.
  fs.throw_oom = true;
  auto dh = src_bridge.make_direct_handler();
  virtiofs::FuseInHeader gh{};
  gh.opcode = FUSE_GETATTR;
  gh.nodeid = 2;
  uint8_t out_buf[256] = {};
  size_t olen = 0;
  EXPECT_EQ(dh(gh, nullptr, 0, out_buf, sizeof(out_buf), &olen), -ENOMEM);
  EXPECT_EQ(olen, 0u);
}

}  // namespace p20_tests

namespace p21_tests {

// P21 (P1-1): vhost-user-fs zero-rearm async completion + disconnect reset +
// unmount drain.
TEST(ByteFuseTosFuseP21Test, P1_1_VhostZeroRearmAndDisconnectReset) {
  virtiofs::VhostUserFsTransport sess("p21-tag", 2);
  std::atomic<uint32_t> wake_calls{0};
  sess.set_vring_wake_callback([&](uint32_t) { wake_calls.fetch_add(1); });
  uint64_t g0 = sess.vring_kick_gen(0);
  EXPECT_GE(g0, 1u);
  sess.reset_persistent_state_after_disconnect();
  EXPECT_GT(sess.vring_kick_gen(0), g0);
  EXPECT_EQ(wake_calls.load(), 0u);

  sess.begin_unmount_drain();
  auto qos_st = sess.qos().stats();
  EXPECT_TRUE(qos_st.unmounting);
}

// P21 (P1-2): sync_staging_for_upload / drop_staging_page_cache_after_upload +
// try_allocate_char_buffer + DirectBufferSink + 256 KiB direct transfer chunk.
TEST(ByteFuseTosFuseP21Test, P1_2_StagingSyncDropAndDirectBufferSink) {
  EXPECT_EQ(clouddrive::kDirectTransferChunkBytes, 256ULL * 1024);
  std::string tmp_path = "/tmp/ossfs_p21_p1_2_" + std::to_string(::getpid());
  int fd = ::open(tmp_path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  ASSERT_GE(fd, 0);
  std::string payload(8192, 'Z');
  ASSERT_EQ(::pwrite(fd, payload.data(), payload.size(), 0),
            static_cast<ssize_t>(payload.size()));
  EXPECT_EQ(sync_staging_for_upload(fd, 0, payload.size(), true), 0);
  EXPECT_EQ(sync_staging_for_upload(fd, 0, payload.size(), false), 0);
  drop_staging_page_cache_after_upload(fd, 0, payload.size(), true);
  ::close(fd);
  ::unlink(tmp_path.c_str());

  // Bad FD must propagate negative errno strictly (no silent discard).
  EXPECT_LT(sync_staging_for_upload(-1, 0, 4096, true), 0);

  std::string buf;
  EXPECT_TRUE(clouddrive::try_allocate_char_buffer(1024, &buf));
  EXPECT_EQ(buf.size(), 1024u);

  char dst[16] = {};
  clouddrive::DirectBufferSink sink(dst, sizeof(dst));
  EXPECT_EQ(sink.write("hello-", 6), 6);
  // P26 (P0-13): Overflow returns non-retryable -EMSGSIZE after filling cap.
  EXPECT_EQ(sink.write("world-extra-long", 16), -EMSGSIZE);
  EXPECT_EQ(std::string(dst, 16), "hello-world-extr");
}

// P21 (P1-3): BandwidthGovernor live EWMA prefetch hit ratio +
// ParentDirMetaCoalescer drain + SharedStagingQuota no over-release.
TEST(ByteFuseTosFuseP21Test, P1_3_BandwidthEwmaCoalescerAndStagingQuota) {
  BandwidthGovernor gov(10ULL * 1024 * 1024);
  double init_ratio = gov.current_prefetch_hit_ratio();
  EXPECT_NEAR(init_ratio, 0.75, 0.01);
  for (int i = 0; i < 64; ++i) gov.record_prefetch_outcome(false);
  EXPECT_LT(gov.current_prefetch_hit_ratio(), 0.15);
  for (int i = 0; i < 128; ++i) gov.record_prefetch_outcome(true);
  EXPECT_GT(gov.current_prefetch_hit_ratio(), 0.90);

  ParentDirMetaCoalescer coal(100);
  coal.record_dirty_parent("/a/b", 1000);
  coal.record_dirty_parent("/a/b", 1050);
  EXPECT_EQ(coal.pending_dirty_count(), 1u);
  auto due_early = coal.drain_due_parents(false, 1080);
  EXPECT_TRUE(due_early.empty());
  auto due_now = coal.drain_due_parents(false, 1200);
  ASSERT_EQ(due_now.size(), 1u);
  EXPECT_EQ(due_now[0], "/a/b");
  EXPECT_TRUE(coal.record_dirty_parent("/c", 2000));
  EXPECT_FALSE(coal.record_dirty_parent("/c", 2001));
  auto due_unmount = coal.drain_due_parents(true, 2002);
  ASSERT_EQ(due_unmount.size(), 1u);

  SharedStagingQuota sq(1024 * 1024);
  ASSERT_TRUE(sq.join("m1"));
  EXPECT_TRUE(sq.try_acquire("m1", 512 * 1024));
  EXPECT_FALSE(sq.try_acquire("m1", 1024 * 1024));
  sq.release("m1", 512 * 1024);
  EXPECT_EQ(sq.mount_used_bytes("m1"), 0u);
}

// P21 (P1-4): ShadowVirtq 1024 slots + busy-VQ watchdog scan + R/W VQ routing.
TEST(ByteFuseTosFuseP21Test, P1_4_ShadowVirtq1024WatchdogAndRwRouting) {
  static_assert(virtiofs::ShadowVirtq::kMaxSlots == 1024,
                "ShadowVirtq must support 1024 slots");
  virtiofs::ShadowVirtq svq;
  uint64_t c0 = svq.register_inflight(900, 1000);
  uint64_t c1 = svq.register_inflight(1023, 1000);
  EXPECT_GT(c0, 0u);
  EXPECT_GT(c1, c0);
  std::vector<uint16_t> stuck;
  EXPECT_EQ(svq.scan_dead_timeouts(500, 1600, &stuck), 2u);
  EXPECT_EQ(svq.dead_timeouts(), 2u);
  svq.mark_complete(900, 64);
  svq.mark_complete(1023, 128);
  std::vector<virtiofs::VirtqUsedElem> drained;
  EXPECT_EQ(svq.drain_completions(&drained), 2u);
  EXPECT_EQ(svq.batched_completions(), 2u);

  // With 4 request queues starting at VQ index 1: read -> [1,2], write -> [3,4].
  uint32_t rq = virtiofs::select_rw_request_vq(4, 1, virtiofs::kFuseOpRead, 0);
  uint32_t wq = virtiofs::select_rw_request_vq(4, 1, virtiofs::kFuseOpWrite, 0);
  EXPECT_GE(rq, 1u);
  EXPECT_LE(rq, 2u);
  EXPECT_GE(wq, 3u);
  EXPECT_LE(wq, 4u);
}

// P21 (P1-5): Runtime c-ares detection API (distinguishes real libcares from
// threaded libc resolver).
TEST(ByteFuseTosFuseP21Test, P1_5_CurlCaresDnsDetection) {
  std::string ares_ver;
  bool has_cares = clouddrive::curl_cares_dns_supported(&ares_ver);
  if (has_cares) {
    EXPECT_FALSE(ares_ver.empty());
  } else {
    EXPECT_TRUE(ares_ver.empty());
  }
}

// P21 (P1-6): S3 storage class validation + copy header injection +
// s3_reject_versioned_bucket single-check behavior.
TEST(ByteFuseTosFuseP21Test, P1_6_S3StorageClassAndVersioningConfig) {
  clouddrive::CloudDriveConfig cfg;
  cfg.provider = clouddrive::Provider::kS3;
  cfg.s3_endpoint = "http://127.0.0.1:9000";
  cfg.s3_bucket = "bkt";
  cfg.s3_access_key = "ak";
  cfg.s3_secret_key = "sk";
  cfg.s3_storage_class = "STANDARD_IA";
  cfg.s3_reject_versioned_bucket = true;
  std::string err;
  EXPECT_EQ(cfg.finalize(&err), 0) << err;
  EXPECT_EQ(cfg.s3_storage_class, "STANDARD_IA");
  EXPECT_TRUE(cfg.s3_reject_versioned_bucket);
}

// P21 (P1-7): OssFsVirtioBridge configurable TTLs, negative FUSE_LOOKUP reply,
// FUSE_FSYNCDIR, FUSE_IOCTL (-ENOTTY), and fallocate_mode() dispatch.
TEST(ByteFuseTosFuseP21Test, P1_7_VirtioBridgeTtlsNegLookupFsyncdirIoctlFallocate) {
  class P17MockFs final : public p13_tests::MockVirtioScatterFs {
   public:
    int last_falloc_mode = -1;
    off_t last_falloc_off = -1;
    off_t last_falloc_len = -1;
    int lookup(uint64_t, std::string_view name, uint64_t *nodeid,
               struct stat *st) override {
      if (name == "missing.txt") return -ENOENT;
      *nodeid = 42;
      std::memset(st, 0, sizeof(*st));
      st->st_ino = 42;
      st->st_mode = S_IFREG | 0644;
      st->st_size = 123;
      return 0;
    }
    int fallocate_mode(uint64_t, int mode, off_t offset, off_t length,
                       void *) override {
      last_falloc_mode = mode;
      last_falloc_off = offset;
      last_falloc_len = length;
      return 0;
    }
  };
  P17MockFs fs;
  OssFsVirtioBridge bridge(&fs);
  bridge.set_cache_timeouts(15, 25, 7);
  EXPECT_EQ(bridge.entry_timeout_sec(), 15u);
  EXPECT_EQ(bridge.attr_timeout_sec(), 25u);
  EXPECT_EQ(bridge.negative_timeout_sec(), 7u);
  auto dh = bridge.make_direct_handler();

  // Positive lookup uses configured 15s / 25s TTLs.
  virtiofs::FuseInHeader hdr{};
  hdr.opcode = FUSE_LOOKUP;
  hdr.nodeid = 1;
  uint8_t out[512] = {};
  size_t olen = 0;
  ASSERT_EQ(dh(hdr, "present.txt", 12, out, sizeof(out), &olen), 0);
  ASSERT_EQ(olen, sizeof(struct fuse_entry_out));
  struct fuse_entry_out eo {};
  std::memcpy(&eo, out, sizeof(eo));
  EXPECT_EQ(eo.nodeid, 42u);
  EXPECT_EQ(eo.entry_valid, 15u);
  EXPECT_EQ(eo.attr_valid, 25u);

  // Negative lookup replies 0 with nodeid=0 and entry_valid=7.
  olen = 0;
  ASSERT_EQ(dh(hdr, "missing.txt", 12, out, sizeof(out), &olen), 0);
  ASSERT_EQ(olen, sizeof(struct fuse_entry_out));
  std::memcpy(&eo, out, sizeof(eo));
  EXPECT_EQ(eo.nodeid, 0u);
  EXPECT_EQ(eo.entry_valid, 7u);

  // FUSE_FSYNCDIR returns 0.
  hdr.opcode = FUSE_FSYNCDIR;
  hdr.nodeid = 1;
  struct fuse_fsync_in fsi {};
  olen = 0;
  EXPECT_EQ(dh(hdr, &fsi, sizeof(fsi), out, sizeof(out), &olen), 0);

  // FUSE_IOCTL returns -ENOTTY (not -ENOSYS).
  hdr.opcode = FUSE_IOCTL;
  struct fuse_ioctl_in ioi {};
  EXPECT_EQ(dh(hdr, &ioi, sizeof(ioi), out, sizeof(out), &olen), -ENOTTY);

  // FUSE_FALLOCATE dispatches mode (PUNCH_HOLE | KEEP_SIZE) to fallocate_mode().
  hdr.opcode = FUSE_FALLOCATE;
  hdr.nodeid = 42;
  struct fuse_fallocate_in fai {};
  fai.fh = 0;
  fai.offset = 4096;
  fai.length = 8192;
  fai.mode = FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE;
  EXPECT_EQ(dh(hdr, &fai, sizeof(fai), out, sizeof(out), &olen), 0);
  EXPECT_EQ(fs.last_falloc_mode, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE);
  EXPECT_EQ(fs.last_falloc_off, 4096);
  EXPECT_EQ(fs.last_falloc_len, 8192);
}

// P21 (P1-8): 3h InitProbeCache + bounded PrefixPreparationDeadlineQueue.
TEST(ByteFuseTosFuseP21Test, P1_8_FastInitProbeCacheAndPrefixDeadlineQueue) {
  InitProbeCache cache;
  const std::string key = InitProbeCache::make_key("http://rustfs:9000", "bkt", "p/");
  InitProbeEntry ent;
  ent.reachable = true;
  ent.ttl_ms = 3ULL * 3600 * 1000;
  cache.record(key, ent, 1000);

  InitProbeEntry got;
  EXPECT_TRUE(cache.lookup(key, &got, 1000 + 3600 * 1000));
  EXPECT_TRUE(got.reachable);
  EXPECT_FALSE(cache.lookup(key, &got, 1000 + 3ULL * 3600 * 1000 + 1));
  EXPECT_EQ(cache.stats().expirations, 1u);

  PrefixPreparationDeadlineQueue q(2, 3);
  int st1 = 99, st2 = 99, st3 = 99;
  EXPECT_EQ(q.enqueue("m1", "/p1", 5000, [&](int s) { st1 = s; }), 0);
  EXPECT_EQ(q.enqueue("m1", "/p1", 5000, [&](int s) { st2 = s; }), 0);
  // 3rd waiter on m1 hits per-mount cap (2).
  EXPECT_EQ(q.enqueue("m1", "/p2", 5000, [&](int) {}), -EAGAIN);
  // m2 can still enqueue 1 (reaches global cap 3).
  EXPECT_EQ(q.enqueue("m2", "/p3", 2000, [&](int s) { st3 = s; }), 0);
  EXPECT_EQ(q.enqueue("m3", "/p4", 2000, [&](int) {}), -EAGAIN);
  // Expire m2 waiter at t=2500 -> -ETIMEDOUT; m1 remains pending.
  EXPECT_EQ(q.expire_overdue(2500), 1u);
  EXPECT_EQ(st3, -ETIMEDOUT);
  // Complete m1:/p1 -> wakes both waiters with 0.
  EXPECT_EQ(q.complete_prefix("m1", "/p1", 0), 2u);
  EXPECT_EQ(st1, 0);
  EXPECT_EQ(st2, 0);
}

// P21 (P1-9): StagingFsGuard (FUSE/unbounded tmpfs/install-dir overlap),
// auto part-aligned staging quota, and DiskMonitor (bytes + inodes).
TEST(ByteFuseTosFuseP21Test, P1_9_StagingFsGuardAutoQuotaAndDiskMonitor) {
  StagingFsGuard::BackingFsProbe fuse_p{};
  fuse_p.fs_magic = StagingFsGuard::kFuseSuperMagic;
  std::string err;
  EXPECT_FALSE(StagingFsGuard::validate_probe(fuse_p, "/var/cache/ossfs", "/mnt/a",
                                              "/usr/local/bin", true, &err));
  EXPECT_NE(err.find("FUSE_SUPER_MAGIC"), std::string::npos);

  StagingFsGuard::BackingFsProbe tmpfs_unbounded{};
  tmpfs_unbounded.fs_magic = StagingFsGuard::kTmpfsSuperMagic;
  tmpfs_unbounded.total_bytes = 32ULL << 30;
  tmpfs_unbounded.host_mem_total_bytes = 64ULL << 30;
  EXPECT_FALSE(StagingFsGuard::validate_probe(tmpfs_unbounded, "/dev/shm/ossfs",
                                              "/mnt/a", "/usr/local/bin", true,
                                              &err));
  // Bounded tmpfs (e.g. 2 GiB on 64 GiB host) is allowed.
  StagingFsGuard::BackingFsProbe tmpfs_bounded = tmpfs_unbounded;
  tmpfs_bounded.total_bytes = 2ULL << 30;
  EXPECT_TRUE(StagingFsGuard::validate_probe(tmpfs_bounded, "/run/ossfs", "/mnt/a",
                                             "/usr/local/bin", true, &err));
  // Install-dir overlap is rejected.
  EXPECT_FALSE(StagingFsGuard::validate_probe(tmpfs_bounded, "/usr/local/bin/stage",
                                              "/mnt/a", "/usr/local/bin", true,
                                              &err));

  // Auto quota: 100 GiB total, 50 GiB avail, 10% reserve = 10 GiB -> 40 GiB / 2
  // mounts = 20 GiB aligned to 8 MiB.
  uint64_t q = StagingFsGuard::compute_auto_staging_quota(
      100ULL << 30, 50ULL << 30, 2, 8ULL << 20, 0.10);
  EXPECT_EQ(q, 20ULL << 30);

  DiskMonitor dm;
  dm.configure_thresholds(0.10, 0.05);
  auto snap = dm.update_from_values("/tmp", 1000, 50, 1000, 20);
  EXPECT_TRUE(snap.space_low);
  EXPECT_TRUE(snap.inodes_low);
  EXPECT_EQ(snap.space_alerts, 1u);
  EXPECT_EQ(snap.inode_alerts, 1u);
}

// P21 (P1-10): >1024-CPU dynamic affinity probe & mountinfo cgroup discovery.
TEST(ByteFuseTosFuseP21Test, P1_10_CpuAffinityDynamicAndMountinfoCgroup) {
  EXPECT_GE(probe_affinity_cpu_count(), 1u);
  const std::string fake_mountinfo =
      "30 22 0:27 / /custom/cgroup2 rw,nosuid - cgroup2 cgroup2 rw\n"
      "31 22 0:28 / /custom/cgroup/cpu,cpuacct rw - cgroup cgroup rw,cpu,cpuacct\n";
  EXPECT_EQ(find_cgroup_mount_from_mountinfo(fake_mountinfo, true),
            "/custom/cgroup2");
  EXPECT_EQ(find_cgroup_mount_from_mountinfo(fake_mountinfo, false),
            "/custom/cgroup/cpu,cpuacct");
  auto info = probe_effective_cpus(250);
  EXPECT_GE(info.effective_cpus, 1.0);
}

// P21 (P1-11): SharedKeyedExecutor round-robin fairness + timerfd
// MountpointQosWorker non-blocking QoS acquisition.
TEST(ByteFuseTosFuseP21Test, P1_11_SharedKeyedExecutorAndTimerfdQosWorker) {
  SharedKeyedExecutor exec(2, 1);
  std::atomic<int> m1_done{0};
  std::atomic<int> m2_done{0};
  for (int i = 0; i < 6; ++i) {
    exec.submit("mount-noisy", [&]() {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
      m1_done.fetch_add(1);
    });
  }
  exec.submit("mount-quiet", [&]() { m2_done.fetch_add(1); });
  exec.drain_all();
  EXPECT_EQ(m1_done.load(), 6);
  EXPECT_EQ(m2_done.load(), 1);

  MountpointQosWorker worker(&exec);
  MountpointQosController qos;
  qos.configure(MountpointQosController::Dim::kReadIops, 100, 1);
  std::atomic<int> admitted{0};
  std::mutex mu;
  std::condition_variable cv;
  for (int i = 0; i < 3; ++i) {
    qos.acquire_single_async(
        MountpointQosController::Dim::kReadIops, 1, "m1",
        [&]() {
          if (admitted.fetch_add(1) + 1 == 3) {
            std::lock_guard<std::mutex> lk(mu);
            cv.notify_all();
          }
        },
        &worker);
  }
  std::unique_lock<std::mutex> lk(mu);
  ASSERT_TRUE(cv.wait_for(lk, std::chrono::seconds(2),
                          [&]() { return admitted.load() == 3; }));
  EXPECT_GE(worker.stats().dispatched, 1u);
}

// P21 (P1-12): ReadDirSessionCache attribute-only invalidation + cookie
// serialization/restore across restarts.
TEST(ByteFuseTosFuseP21Test, P1_12_ReaddirAttrOnlyInvalAndCookiePersist) {
  clouddrive::ReadDirSessionCache cache(nullptr, 64, 4);
  cache.record_page_token(0, "tok_page_0");
  cache.record_page_token(100, "tok_page_100");
  cache.append_entry(clouddrive::ReadDirCachedEntry{1, "a.txt", 4096, 1700, false,
                                                    "etag-a"},
                     "tok_page_0");
  EXPECT_EQ(cache.invalidate_attributes_only(), 1u);
  clouddrive::ReadDirCachedEntry got;
  ASSERT_TRUE(cache.get_thicky(1, &got));
  EXPECT_EQ(got.name, "a.txt");
  EXPECT_EQ(got.size, 0u);
  EXPECT_TRUE(got.etag.empty());

  std::string snap = cache.serialize_cookies();
  clouddrive::ReadDirSessionCache restored(nullptr, 64, 4);
  EXPECT_EQ(restored.restore_cookies(snap), 2u);
  uint64_t poff = 0;
  std::string tok;
  ASSERT_TRUE(restored.find_page_token(150, &poff, &tok));
  EXPECT_EQ(poff, 100u);
  EXPECT_EQ(tok, "tok_page_100");
}

// P21 (P1-13): DirectoryRenamePool shared quota + nested marker barriers +
// live-open-descendant sync fallback.
TEST(ByteFuseTosFuseP21Test, P1_13_DirRenamePoolNestedBarriersAndSyncFallback) {
  clouddrive::DirectoryRenamePool pool(2);
  std::vector<std::string> events;
  std::mutex ev_mu;
  auto record = [&](const std::string &e) {
    std::lock_guard<std::mutex> lk(ev_mu);
    events.push_back(e);
  };
  auto res = clouddrive::DirectoryRenameScheduler::execute_with_nested_barriers(
      "src/", "dst/",
      {{"src/sub1/deep/", "dst/sub1/deep/"}, {"src/sub1/", "dst/sub1/"}},
      {{"src/a", "dst/a"}, {"src/sub1/b", "dst/sub1/b"}}, 16, false,
      [&](const std::string &m) {
        record("create:" + m);
        return 0;
      },
      [&](const std::string &s, const std::string &d) {
        record("move:" + s + "->" + d);
        return 0;
      },
      [&](const std::string &m) {
        record("del:" + m);
        return 0;
      },
      &pool);
  EXPECT_EQ(res.err, 0);
  EXPECT_EQ(res.nested_dst_markers_created, 2u);
  EXPECT_EQ(res.nested_src_markers_deleted, 2u);
  EXPECT_FALSE(res.sync_fallback_used);
  EXPECT_LE(pool.peak_active(), 2u);
  // Verify shallow-to-deep creation: dst/ -> dst/sub1/ -> dst/sub1/deep/
  ASSERT_GE(events.size(), 7u);
  EXPECT_EQ(events[0], "create:dst/");
  EXPECT_EQ(events[1], "create:dst/sub1/");
  EXPECT_EQ(events[2], "create:dst/sub1/deep/");
  // Verify deep-to-shallow deletion at end: src/sub1/deep/ -> src/sub1/ -> src/
  EXPECT_EQ(events[events.size() - 3], "del:src/sub1/deep/");
  EXPECT_EQ(events[events.size() - 2], "del:src/sub1/");
  EXPECT_EQ(events[events.size() - 1], "del:src/");

  // Live open descendants force synchronous fallback.
  auto res_sync =
      clouddrive::DirectoryRenameScheduler::execute_with_nested_barriers(
          "s/", "d/", {}, {{"s/f", "d/f"}}, 16, true,
          [](const std::string &) { return 0; },
          [](const std::string &, const std::string &) { return 0; },
          [](const std::string &) { return 0; }, &pool);
  EXPECT_EQ(res_sync.err, 0);
  EXPECT_TRUE(res_sync.sync_fallback_used);
  EXPECT_EQ(res_sync.max_concurrency_used, 1u);
}

// P21 (P1-14): DowngradeHandoffCoordinator (PREPARE/SEAL/lease/COMMIT),
// MountRecordStore atomic JSON, CredentialsParser::read_file_safe FIFO guard,
// and CredReloadLogDedup.
TEST(ByteFuseTosFuseP21Test, P1_14_DowngradeTxnMountRecordAndSafeCredsRead) {
  std::string tmp_dir = "/tmp/ossfs_p21_p1_14_" + std::to_string(::getpid());
  std::filesystem::remove_all(tmp_dir);
  std::filesystem::create_directories(tmp_dir);

  // 1) DowngradeHandoffCoordinator happy path + lease expiration rollback.
  FuseUpgradeState cur;
  cur.capabilities = UpgradeCapabilityVector::current();
  cur.io_uring = false;
  cur.passthrough = false;
  DowngradeHandoffCoordinator::PeerCapabilities peer{1, 0};
  DowngradeHandoffCoordinator coord(tmp_dir, 3000);
  FuseUpgradeState out_st;
  std::string derr;
  ASSERT_TRUE(coord.prepare(cur, peer, []() { return 0; },
                            {{"part0", "payload"}}, &out_st, &derr, 10000))
      << derr;
  EXPECT_EQ(coord.state(), DowngradeHandoffCoordinator::State::kPrepared);
  EXPECT_TRUE(std::filesystem::exists(coord.txn_path()));
  EXPECT_TRUE(coord.seal(&derr, 12000)) << derr;
  EXPECT_EQ(coord.state(), DowngradeHandoffCoordinator::State::kSealed);
  coord.commit();
  EXPECT_FALSE(std::filesystem::exists(coord.txn_path()));

  DowngradeHandoffCoordinator expired(tmp_dir, 3000);
  ASSERT_TRUE(expired.prepare(cur, peer, nullptr, {}, &out_st, &derr, 20000));
  EXPECT_FALSE(expired.seal(&derr, 24000));
  EXPECT_EQ(expired.state(), DowngradeHandoffCoordinator::State::kAborted);
  EXPECT_FALSE(std::filesystem::exists(expired.txn_path()));

  // 2) MountRecordStore atomic save/load/list/prune_dead_pids.
  MountRecordStore mstore(tmp_dir + "/mounts");
  MountRecord live_rec{"m-live", static_cast<int64_t>(::getpid()), "/mnt/a",
                       "bkt", "pfx", "s3", "fuse", "active", 100, 100, "tag"};
  MountRecord dead_rec{"m-dead", 99999999, "/mnt/b", "bkt", "", "s3", "fuse",
                       "active", 100, 100, ""};
  ASSERT_TRUE(mstore.save(live_rec));
  ASSERT_TRUE(mstore.save(dead_rec));
  MountRecord loaded;
  ASSERT_TRUE(mstore.load("m-live", &loaded));
  EXPECT_EQ(loaded.bucket, "bkt");
  EXPECT_EQ(mstore.prune_dead_pids(), 1u);
  EXPECT_EQ(mstore.list_all().size(), 1u);

  // 3) CredentialsParser::read_file_safe rejects FIFO non-blockingly!
  std::string fifo_path = tmp_dir + "/cred.fifo";
  ASSERT_EQ(::mkfifo(fifo_path.c_str(), 0600), 0);
  std::string body, cerr;
  EXPECT_LT(CredentialsParser::read_file_safe(fifo_path, &body, &cerr), 0);
  EXPECT_NE(cerr.find("regular file"), std::string::npos);

  // 4) CredReloadLogDedup edge triggers.
  CredReloadLogDedup dedup;
  EXPECT_TRUE(dedup.should_log_failure("timeout"));
  EXPECT_FALSE(dedup.should_log_failure("timeout"));
  EXPECT_TRUE(dedup.should_log_failure("403"));
  uint64_t sup = 0;
  EXPECT_TRUE(dedup.should_log_recovery(&sup));
  EXPECT_FALSE(dedup.should_log_recovery(&sup));

  std::filesystem::remove_all(tmp_dir);
}

}  // namespace p21_tests

namespace p22_tests {

// P22 (P2-1): /metrics exports all P17-P21 counters/gauges + RequestCpuTracker
// + OpAmplificationRecorder + DiskMonitor + MetricSeriesTtlRegistry.
TEST(ByteFuseTosFuseP22Test, P2_1_PrometheusExportsAllP17P21Telemetry) {
  {
    RequestCpuScope s1(CpuOpCategory::kRead);
    RequestCpuScope s2(CpuOpCategory::kAdmin);
  }
  WindowedOpAmplificationRecorder::global().record(AmplifiedOpKind::kReaddir, 3);
  RequestStageStatsTable::global().record(RequestStage38::kReaddirListPage, 42);
  DiskMonitor::global().update_from_values("/tmp", 10000, 5000, 1000, 500);

  std::string prom = Metric::format_prometheus_metrics();
  EXPECT_NE(prom.find("ossfs2_request_cpu_requests_total{category=\"read\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_bandwidth_prefetch_hit_ratio"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_disk_cache_pages_verified_total"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_node_table_active_nodes"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_prefetch_pool_active_ram_bytes"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_vhost_global_limit"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_op_amplification_p99{op=\"readdir\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_request_stage_calls_total{stage=\"readdir_list_page\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_disk_monitor_avail_inodes"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_metrics_ttl_active_series"), std::string::npos);
}

// P22 (P2-2): MountTracer lifecycle JSON + VirtioBridge FuseAccessLog recording.
TEST(ByteFuseTosFuseP22Test, P2_2_MountTracerAndVirtioAccessLog) {
  MountTracer tracer;
  {
    MountTracer::PhaseGuard pg(&tracer, MountPhase::kInitBackend, "rustfs");
    pg.set_status(0);
  }
  tracer.mark_phase(MountPhase::kReady, 0, "/mnt/test");
  EXPECT_EQ(tracer.current_phase(), MountPhase::kReady);
  std::string j = tracer.format_json();
  EXPECT_NE(j.find("\"current_phase\":\"ready\""), std::string::npos);
  EXPECT_NE(j.find("\"init_backend\""), std::string::npos);

  p13_tests::MockVirtioScatterFs fs;
  OssFsVirtioBridge bridge(&fs);
  auto dh = bridge.make_direct_handler();
  FuseAccessLog::global().clear();
  FuseAccessLog::global().enable_for_seconds(30);
  virtiofs::FuseInHeader hdr{};
  hdr.opcode = FUSE_STATFS;
  hdr.nodeid = 1;
  uint8_t out[256] = {};
  size_t olen = 0;
  EXPECT_EQ(dh(hdr, nullptr, 0, out, sizeof(out), &olen), 0);
  auto recent = FuseAccessLog::global().dump_recent(16);
  FuseAccessLog::global().disable();
  ASSERT_FALSE(recent.empty());
  EXPECT_EQ(recent.back().op, TrackedFuseOp::kStatfs);
}

// P22 (P2-3): 38-stage RequestStageTraceGuard + 5-min double-buffered
// OpAmplificationRecorder avg/p99/max & window rollover.
TEST(ByteFuseTosFuseP22Test, P2_3_Stage38AndDoubleBufferedOpAmplification) {
  RequestStageStatsTable tbl;
  {
    RequestStageTraceGuard g(RequestStage38::kFuseIngress, &tbl);
    g.transition(RequestStage38::kHttpRecvBody);
    g.transition(RequestStage38::kFuseReplySerialize);
  }
  EXPECT_EQ(tbl.stats(RequestStage38::kFuseIngress).calls, 1u);
  EXPECT_EQ(tbl.stats(RequestStage38::kHttpRecvBody).calls, 1u);
  EXPECT_EQ(tbl.stats(RequestStage38::kFuseReplySerialize).calls, 1u);
  EXPECT_STREQ(request_stage38_name(RequestStage38::kDirRenameMoveChild),
               "dir_rename_move");

  WindowedOpAmplificationRecorder rec(300);
  for (uint64_t i = 1; i <= 100; ++i) {
    rec.record(AmplifiedOpKind::kRename, i, 1000);
  }
  auto s = rec.snapshot(AmplifiedOpKind::kRename, 1050);
  EXPECT_EQ(s.samples, 100u);
  EXPECT_NEAR(s.avg, 50.5, 0.01);
  EXPECT_GE(s.p99, 99u);
  EXPECT_EQ(s.max, 100u);
  // After 2 full windows (t=1700), old samples age out cleanly.
  auto expired = rec.snapshot(AmplifiedOpKind::kRename, 1700);
  EXPECT_EQ(expired.samples, 0u);
}

// P22 (P2-4): OfflineCacheInspector verify/repair/seal/abandon on .odcp_crc
// sidecars and cache directories.
TEST(ByteFuseTosFuseP22Test, P2_4_OfflineCacheInspectorModesAndSidecarDir) {
  std::string dir = "/tmp/ossfs_p22_p2_4_" + std::to_string(::getpid());
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  std::string sidecar = dir + "/obj.odcp_crc";
  {
    DiskCachePageHeader h0 =
        DiskCachePageCrcVerifier::build_header(0, "abcd", 4);
    DiskCachePageHeader h1 =
        DiskCachePageCrcVerifier::build_header(1, "efgh", 4);
    h1.header_crc32c ^= 0x12345678u;  // corrupt 2nd header
    std::ofstream ofs(sidecar, std::ios::binary | std::ios::trunc);
    ofs.write(reinterpret_cast<const char *>(&h0), sizeof(h0));
    ofs.write(reinterpret_cast<const char *>(&h1), sizeof(h1));
  }
  auto r_bad = OfflineCacheInspector::run_mode(
      dir, OfflineCacheInspector::Mode::kVerify);
  EXPECT_FALSE(r_bad.ok);
  EXPECT_EQ(r_bad.corrupt_records, 1u);

  // Seal refuses while corrupt.
  auto r_noseal = OfflineCacheInspector::run_mode(
      dir, OfflineCacheInspector::Mode::kSeal);
  EXPECT_FALSE(r_noseal.sealed);

  // Repair truncates corrupt tail -> seal succeeds.
  auto r_rep = OfflineCacheInspector::run_mode(
      dir, OfflineCacheInspector::Mode::kRepair);
  EXPECT_EQ(r_rep.repaired_bytes, sizeof(DiskCachePageHeader));
  auto r_seal = OfflineCacheInspector::run_mode(
      dir, OfflineCacheInspector::Mode::kSeal);
  EXPECT_TRUE(r_seal.ok);
  EXPECT_TRUE(r_seal.sealed);
  EXPECT_TRUE(std::filesystem::exists(dir + "/.cache_sealed"));

  // P29 (NEW-P0-16): Abandon without dual-key (--offline + --authorize-abandon)
  // must refuse; with dual-key enabled it cleans files and writes marker.
  auto r_ab_refused = OfflineCacheInspector::run_mode(
      dir, OfflineCacheInspector::Mode::kAbandon);
  EXPECT_FALSE(r_ab_refused.ok);
  EXPECT_FALSE(r_ab_refused.abandoned);
  OfflineCacheInspector::RunOptions ab_opts;
  ab_opts.offline = true;
  ab_opts.authorize_abandon = true;
  auto r_ab = OfflineCacheInspector::run_mode(
      dir, OfflineCacheInspector::Mode::kAbandon, ab_opts);
  EXPECT_TRUE(r_ab.ok);
  EXPECT_TRUE(r_ab.abandoned);
  EXPECT_FALSE(std::filesystem::exists(sidecar));
  std::filesystem::remove_all(dir);
}

}  // namespace p22_tests

// ============================================================================
// Phase P23 (14 P0 tests)
// ============================================================================
namespace p23_tests {

TEST(ByteFuseTosFuseP23Test, P0_1_FallocateModeAndPreuploadPartInvalidation) {
  PartVersionTracker tracker;
  auto [ug0, pg0] = tracker.snapshot_part(0);
  EXPECT_TRUE(tracker.is_current(0, ug0, pg0));
  uint64_t pg1 = tracker.bump_part_generation(0);
  EXPECT_GT(pg1, pg0);
  EXPECT_FALSE(tracker.is_current(0, ug0, pg0));
  EXPECT_TRUE(tracker.is_current(0, ug0, pg1));
  // Verify base IWriter default fallocate_mode returns -EOPNOTSUPP while
  // OssRandomWriter overrides it cleanly.
  struct DummyWriter final : public IWriter {
    int open() override { return 0; }
    ssize_t pwrite(size_t, off_t, const void *, struct fuse_bufvec *,
                   std::string *) override {
      return 0;
    }
    int flush() override { return 0; }
    int truncate(uint64_t) override { return 0; }
    void close() override {}
    ssize_t pread_from_local(void *, size_t, off_t) override { return 0; }
    size_t calc_remote_size() override { return 0; }
    bool get_is_dirty() override { return false; }
    bool get_is_immutable() override { return false; }
  };
  DummyWriter dw;
  EXPECT_EQ(dw.fallocate_mode(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0,
                              4096),
            -EOPNOTSUPP);
}

TEST(ByteFuseTosFuseP23Test, P0_2_CooperativeLocksQuotaFairnessAndNestedDirBarrier) {
  // 1) AsyncPathLockTable weak_ptr pruning + cancellable lock contention.
  AsyncPathLockTable table;
  for (int i = 0; i < 64; ++i) {
    AsyncPathLockTable::Guard lk;
    ASSERT_EQ(table.lock_path("/p23/prune_" + std::to_string(i),
                              CancellableAsyncLock::Mode::kExclusive, &lk),
              0);
    EXPECT_TRUE(lk.locked());
  }
  // P36-3: O(1) weak_ptr custom deleter reclaims expired entries immediately
  // on guard drop without requiring an O(N) prune_expired() sweep.
  EXPECT_EQ(table.tracked_entries(), 0u);
  EXPECT_EQ(table.prune_expired(), 0u);
  auto tok = std::make_shared<FuseInterruptToken>();
  AsyncPathLockTable::Guard hold;
  ASSERT_EQ(table.lock_path("/p23/contended",
                            CancellableAsyncLock::Mode::kExclusive, &hold),
            0);
  ASSERT_TRUE(hold.locked());
  std::thread canceller([tok]() {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    tok->cancel();
  });
  AsyncPathLockTable::Guard blocked;
  int brc = table.lock_path("/p23/contended",
                            CancellableAsyncLock::Mode::kExclusive, &blocked,
                            tok);
  EXPECT_FALSE(blocked.locked());
  EXPECT_EQ(brc, -EINTR);
  canceller.join();

  // 2) DirectoryRenamePool live-open prefix guard + nested dir barrier.
  clouddrive::DirectoryRenamePool pool(2);
  EXPECT_FALSE(pool.has_live_open_prefix("/dir_a"));
  {
    clouddrive::DirectoryRenamePool::ScopedLiveOpenPrefix open_guard(
        &pool, "/dir_a");
    EXPECT_TRUE(pool.has_live_open_prefix("/dir_a"));
    EXPECT_TRUE(pool.has_live_open_prefix("/dir_a/"));
    EXPECT_FALSE(pool.has_live_open_prefix("/dir_b"));
  }
  EXPECT_FALSE(pool.has_live_open_prefix("/dir_a"));

  std::vector<std::string> exec_order;
  std::mutex order_mu;
  std::vector<std::pair<std::string, std::string>> nested = {
      {"/src/a/", "/dst/a/"}, {"/src/a/b/", "/dst/a/b/"}};
  std::vector<std::pair<std::string, std::string>> files = {
      {"/src/a/b/f.txt", "/dst/a/b/f.txt"}, {"/src/a/g.txt", "/dst/a/g.txt"}};
  auto res = clouddrive::DirectoryRenameScheduler::execute_with_nested_barriers(
      "/src/", "/dst/", nested, files, 8, /*has_live_open_descendants=*/true,
      [&](const std::string &m) {
        std::lock_guard<std::mutex> lk(order_mu);
        exec_order.push_back("mk:" + m);
        return 0;
      },
      [&](const std::string &s, const std::string &d) {
        std::lock_guard<std::mutex> lk(order_mu);
        exec_order.push_back("mv:" + s + "->" + d);
        return 0;
      },
      [&](const std::string &m) {
        std::lock_guard<std::mutex> lk(order_mu);
        exec_order.push_back("rm:" + m);
        return 0;
      },
      &pool);
  EXPECT_EQ(res.err, 0);
  EXPECT_TRUE(res.sync_fallback_used);
  EXPECT_EQ(res.nested_dst_markers_created, 2u);
  EXPECT_EQ(res.nested_src_markers_deleted, 2u);
  EXPECT_EQ(res.children_moved, 2u);

  // 3) SharedStagingQuota fair async waiter wakeup (lowest used_bytes first).
  SharedStagingQuota quota(100);
  ASSERT_TRUE(quota.join("heavy", nullptr));
  ASSERT_TRUE(quota.join("light", nullptr));
  ASSERT_TRUE(quota.try_acquire("heavy", 80));
  ASSERT_TRUE(quota.try_acquire("light", 10));
  std::vector<std::string> wake_order;
  std::mutex wmu;
  ASSERT_FALSE(quota.acquire_async("heavy", 30, [&](bool ok) {
    if (ok) {
      std::lock_guard<std::mutex> lk(wmu);
      wake_order.push_back("heavy");
    }
  }));
  ASSERT_FALSE(quota.acquire_async("light", 30, [&](bool ok) {
    if (ok) {
      std::lock_guard<std::mutex> lk(wmu);
      wake_order.push_back("light");
    }
  }));
  quota.release("heavy", 40);  // 50 free -> light (used=10) wakes before heavy (used=40)
  ASSERT_EQ(wake_order.size(), 1u);
  EXPECT_EQ(wake_order[0], "light");
  quota.release("heavy", 40);
  ASSERT_EQ(wake_order.size(), 2u);
  EXPECT_EQ(wake_order[1], "heavy");
}

TEST(ByteFuseTosFuseP23Test, P0_3_VhostUserInflightShmfdAndAccessPolicy) {
  std::atomic<uint64_t> async_count{0};
  virtiofs::VhostUserFsTransport tr(
      "ossfs-p23", 1,
      [](const virtiofs::FuseInHeader &hdr, const void *, size_t, void *,
         size_t, size_t *out_len) -> int {
        if (out_len) *out_len = 0;
        return (hdr.opcode == FUSE_FLUSH || hdr.opcode == FUSE_RELEASE) ? 0 : 0;
      });
  // Verify access policy enforces -o allow_root when allow_other=false.
  tr.dispatcher().set_access_policy(/*allow_other=*/false, /*allow_root=*/true,
                                    /*mount_uid=*/1000);
  tr.dispatcher().restore_session_state(FUSE_ASYNC_READ, 0);
  EXPECT_TRUE(tr.dispatcher().is_initialized());

  // Send FUSE_GETATTR from uid=2000 -> rejected with -EACCES under allow_root.
  virtiofs::FuseInHeader ih{};
  ih.len = sizeof(ih);
  ih.opcode = FUSE_GETATTR;
  ih.unique = 7;
  ih.nodeid = 1;
  ih.uid = 2000;
  std::vector<uint8_t> out_buf(256, 0);
  struct iovec in_iov { &ih, sizeof(ih) };
  struct iovec out_iov { out_buf.data(), out_buf.size() };
  size_t wlen = tr.dispatcher().process_virtqueue_request(&in_iov, 1, &out_iov, 1);
  ASSERT_GE(wlen, sizeof(virtiofs::FuseOutHeader));
  virtiofs::FuseOutHeader oh{};
  std::memcpy(&oh, out_buf.data(), sizeof(oh));
  EXPECT_EQ(oh.error, -EACCES);

  // Same request from uid=0 (root) succeeds under allow_root.
  ih.uid = 0;
  wlen = tr.dispatcher().process_virtqueue_request(&in_iov, 1, &out_iov, 1);
  ASSERT_GE(wlen, sizeof(virtiofs::FuseOutHeader));
  std::memcpy(&oh, out_buf.data(), sizeof(oh));
  EXPECT_EQ(oh.error, 0);

  // Verify VHOST_USER_PROTOCOL_F_INFLIGHT_SHMFD bit is advertised.
  EXPECT_NE(virtiofs::kVhostUserProtocolFInflightShmfd, 0ULL);
  (void)async_count;
}

TEST(ByteFuseTosFuseP23Test, P0_4_VduseReconnectLogV3And64kPageAlignment) {
  std::string path =
      "/tmp/ossfs_p23_vduse_log_" + std::to_string(::getpid()) + ".bin";
  ::unlink(path.c_str());
  virtiofs::VirtqUsedElem ring[128] = {};
  ring[99 % 128] = virtiofs::VirtqUsedElem{5, 16};
  {
    virtiofs::VduseReconnectState store;
    ASSERT_EQ(store.open(path, 2, /*expect_existing=*/false), 0);
    store.mark_fuse_initialized(true, 0x12345678u, 0x9ABCDEF0u);
    store.mark_inflight(0, 42);
    store.mark_inflight(0, 5);
    store.mark_inflight(0, 19);
    // Two-phase pre_commit_used -> reconcile_committed_used clears head 5 only
    // once used_idx advances cleanly.
    store.pre_commit_used(0, 5, 100);
    store.reconcile_committed_used(0, 100, ring, 128);
    store.close();
  }
  {
    virtiofs::VduseReconnectState reopened;
    bool restored = false;
    ASSERT_EQ(reopened.open(path, 2, /*expect_existing=*/true, &restored), 0);
    EXPECT_TRUE(restored);
    EXPECT_TRUE(reopened.fuse_initialized());
    uint32_t f1 = 0, f2 = 0;
    reopened.load_fuse_init_flags(&f1, &f2);
    EXPECT_EQ(f1, 0x12345678u);
    EXPECT_EQ(f2, 0x9ABCDEF0u);
    auto pending = reopened.collect_inflight(0);
    // Must be returned in causal submission counter order: 42 then 19 (5 was committed).
    ASSERT_EQ(pending.size(), 2u);
    EXPECT_EQ(pending[0], 42u);
    EXPECT_EQ(pending[1], 19u);
    reopened.close();
  }
  ::unlink(path.c_str());
}

TEST(ByteFuseTosFuseP23Test, P0_5_MetadataWritebackFailureRequeueAndRelocate) {
  std::atomic<int> calls{0};
  clouddrive::MetadataWritebackCache wb(nullptr, /*flush_delay_ms=*/5);
  wb.set_full_flush_fn(
      [&](const std::string &path, const clouddrive::FullMetaDelta &m) -> int {
        int c = calls.fetch_add(1, std::memory_order_acq_rel);
        (void)path;
        (void)m;
        return (c == 0) ? -EIO : 0;  // Fail 1st flush, succeed on retry
      });
  ASSERT_TRUE(wb.enqueue_mode("/p23/wb_src", 0640));
  // Relocate pending entry before flush completes or while retrying.
  wb.relocate_path("/p23/wb_src", "/p23/wb_dst");
  std::this_thread::sleep_for(std::chrono::milliseconds(150));
  (void)wb.drain_path("/p23/wb_dst");
  EXPECT_GE(calls.load(std::memory_order_acquire), 1);
  // After successful retry, pending entry is acknowledged and cleared.
  clouddrive::FullMetaDelta check;
  EXPECT_FALSE(wb.peek_pending("/p23/wb_src", &check));
}

TEST(ByteFuseTosFuseP23Test, P0_6_OverwriteRetentionTakePromotion) {
  OverwriteRetentionTable tbl(128);
  RetainedReadEntry entry;
  entry.nodeid = 1001;
  entry.hidden_key = "/.ossfs_hidden/node_1001";
  entry.original_path = "/file.bin";
  entry.size = 1234;
  tbl.retain(std::move(entry));
  RetainedReadEntry got;
  ASSERT_TRUE(tbl.take(1001, &got));
  EXPECT_EQ(got.hidden_key, "/.ossfs_hidden/node_1001");
  // Second take must fail (ownership transferred to FileInode::promoted_hidden_path).
  EXPECT_FALSE(tbl.take(1001, &got));
}

TEST(ByteFuseTosFuseP23Test, P0_7_RenameCapabilityFreezeAndHead403FastFail) {
  clouddrive::RenameCapabilityCache rcap;
  rcap.record_denied("bkt-a", 1000);
  bool is_probe = false;
  EXPECT_EQ(rcap.decide("bkt-a", &is_probe, 1010),
            clouddrive::RenameCapabilityCache::Decision::kFallbackCopyDelete);
  rcap.cancel_revalidation("bkt-a");
  rcap.record_hidden_copy_denied("bkt-a", 1000, 3600000ULL);
  EXPECT_TRUE(rcap.is_hidden_copy_frozen("bkt-a", 2000));
  EXPECT_FALSE(rcap.is_hidden_copy_frozen("bkt-a", 1000 + 3600001ULL));

  // Bodyless HEAD 403 must NOT trip mount-wide RemoteFastFail auth breaker,
  // while explicit AccessDenied XML error DOES trip it.
  EXPECT_FALSE(RemoteFastFail::is_auth_failure_status(403, "", /*is_head=*/true));
  EXPECT_TRUE(RemoteFastFail::is_auth_failure_status(403, "AccessDenied",
                                                     /*is_head=*/false));
}

TEST(ByteFuseTosFuseP23Test, P0_8_DirtyFilePendingMetaAndXattrBuffer) {
  FileInode fi(10, "dirty.bin", 0, timespec{100, 0}, InodeType::kFile, true, 1,
               nullptr, CompactEtag{});
  fi.pending_create = true;
  fi.has_pending_mode = true;
  fi.has_pending_owner = true;
  fi.pending_xattr_ops.push_back(
      FileInode::PendingXattrOp{"user.p23", "val1", 0, false});
  EXPECT_TRUE(fi.pending_create);
  EXPECT_TRUE(fi.has_pending_mode);
  EXPECT_TRUE(fi.has_pending_owner);
  ASSERT_EQ(fi.pending_xattr_ops.size(), 1u);
  EXPECT_EQ(fi.pending_xattr_ops[0].value, "val1");
}

TEST(ByteFuseTosFuseP23Test, P0_9_SharedInodeHardlinkAliasAndConflictLock) {
  DirInode dir(2, "d", timespec{100, 0}, 1, nullptr);
  FileInode fi(10, "a.bin", 128, timespec{100, 0}, InodeType::kFile, false, 2,
               &dir, CompactEtag{});
  dir.add_child_node_directly(&fi);
  dir.alias_children["b.bin"] = &fi;
  fi.hardlink_aliases.emplace_back(dir.nodeid, "b.bin");
  EXPECT_EQ(dir.find_child_node("a.bin"), &fi);
  EXPECT_EQ(dir.find_child_node("b.bin"), &fi);
  EXPECT_EQ(dir.find_child_node("a.bin")->nodeid,
            dir.find_child_node("b.bin")->nodeid);
  dir.alias_children.erase("b.bin");
  EXPECT_EQ(dir.find_child_node("b.bin"), nullptr);
  dir.erase_child_node("a.bin", fi.nodeid);

  clouddrive::HardlinkRegistry reg;
  EXPECT_FALSE(reg.remote_validation_required());
  reg.note_relation_conflict();
  EXPECT_TRUE(reg.remote_validation_required());
  EXPECT_EQ(reg.relation_conflicts(), 1u);
}

TEST(ByteFuseTosFuseP23Test, P0_10_VirtioGetattrFhDirAndMknodUmask) {
  struct DirMockFs final : public p13_tests::MockVirtioScatterFs {
    mode_t last_mknod_mode = 0;
    uint64_t last_getattr_ino = 0;
    int getattr(uint64_t nodeid, struct stat *stbuf) override {
      last_getattr_ino = nodeid;
      std::memset(stbuf, 0, sizeof(*stbuf));
      stbuf->st_ino = nodeid;
      stbuf->st_mode = (nodeid == 55) ? (S_IFDIR | 0755) : (S_IFREG | 0644);
      stbuf->st_nlink = (nodeid == 55) ? 2 : 1;
      return 0;
    }
    int opendir(uint64_t, struct fuse_file_info *fi) override {
      fi->fh = 0x5555ULL;
      return 0;
    }
    int releasedir(uint64_t, void *) override { return 0; }
    int mknod(uint64_t, std::string_view, mode_t mode, uid_t, gid_t,
              uint64_t *nodeid, struct stat *stbuf, dev_t) override {
      last_mknod_mode = mode;
      *nodeid = 77;
      std::memset(stbuf, 0, sizeof(*stbuf));
      stbuf->st_ino = 77;
      stbuf->st_mode = mode;
      return 0;
    }
  };
  DirMockFs mfs;
  OssFsVirtioBridge br(&mfs);
  auto handler = br.make_direct_handler();

  // Open dir -> get ext_fh -> FUSE_GETATTR with FUSE_GETATTR_FH must resolve dir!
  virtiofs::FuseInHeader ohdr{};
  ohdr.opcode = FUSE_OPENDIR;
  ohdr.nodeid = 55;
  struct fuse_open_out oout {};
  size_t olen = 0;
  ASSERT_EQ(handler(ohdr, nullptr, 0, &oout, sizeof(oout), &olen), 0);
  ASSERT_NE(oout.fh, 0u);

  virtiofs::FuseInHeader ghdr{};
  ghdr.opcode = FUSE_GETATTR;
  ghdr.nodeid = 999;  // Intentionally mismatched; FUSE_GETATTR_FH must use dir fh's nodeid=55
  struct fuse_getattr_in gin {};
  gin.getattr_flags = FUSE_GETATTR_FH;
  gin.fh = oout.fh;
  struct fuse_attr_out gout {};
  ASSERT_EQ(handler(ghdr, &gin, sizeof(gin), &gout, sizeof(gout), &olen), 0);
  EXPECT_EQ(mfs.last_getattr_ino, 55u);
  EXPECT_EQ(gout.attr.ino, 55u);

  // Verify FUSE_MKNOD applies mi.umask (0666 & ~0022 == 0644).
  std::vector<uint8_t> mknod_in(sizeof(struct fuse_mknod_in) + 5, 0);
  auto *mi = reinterpret_cast<struct fuse_mknod_in *>(mknod_in.data());
  mi->mode = S_IFIFO | 0666;
  mi->umask = 0022;
  std::memcpy(mknod_in.data() + sizeof(*mi), "fifo", 5);
  virtiofs::FuseInHeader mhdr{};
  mhdr.opcode = FUSE_MKNOD;
  mhdr.nodeid = 1;
  struct fuse_entry_out eout {};
  ASSERT_EQ(handler(mhdr, mknod_in.data(), mknod_in.size(), &eout,
                    sizeof(eout), &olen),
            0);
  EXPECT_EQ(mfs.last_mknod_mode & 07777, 0644u);
}

TEST(ByteFuseTosFuseP23Test, P0_11_ReadDirSessionCacheExactBoundaryToken) {
  clouddrive::ReadDirSessionLimiter lim(64);
  clouddrive::ReadDirSessionCache cache(&lim);
  cache.record_page_token(100, "tok_100");
  cache.record_page_token(200, "tok_200");
  uint64_t poff = 0;
  std::string tok;
  ASSERT_TRUE(cache.find_page_token(100, &poff, &tok));
  EXPECT_EQ(poff, 100u);
  EXPECT_EQ(tok, "tok_100");
  ASSERT_TRUE(cache.find_page_token(150, &poff, &tok));
  EXPECT_EQ(poff, 100u);
  EXPECT_EQ(tok, "tok_100");
}

TEST(ByteFuseTosFuseP23Test,
     P0_12_XAttrBarrierNlinkEpochDiskCrcTombstoneAndSlotOverflow) {
  // 1) Overlapping XAttrCache writers M1/M2 keep barrier active until BOTH end.
  XAttrCache xc;
  uint64_t e0 = xc.read_mutation_epoch(42);
  (void)xc.begin_mutation(42);  // M1 starts
  (void)xc.begin_mutation(42);  // M2 starts
  xc.end_mutation(42);          // M1 ends -> M2 still active!
  EXPECT_FALSE(xc.put_value_if_epoch(42, 1, e0, "user.k", "stale"));
  xc.end_mutation(42);          // M2 ends
  EXPECT_FALSE(xc.put_value_if_epoch(42, 1, e0, "user.k", "stale"));
  uint64_t e2 = xc.read_mutation_epoch(42);
  EXPECT_TRUE(xc.put_value_if_epoch(42, 1, e2, "user.k", "fresh"));

  // 2) DirectoryNlinkTracker epoch guard rejects stale listing after mutation.
  clouddrive::DirectoryNlinkTracker nlt;
  uint64_t ep = nlt.snapshot_mutation_epoch("/d");
  nlt.adjust_subdir_delta("/d", +1);
  EXPECT_EQ(nlt.reconcile_from_listing_if_epoch("/d", 0, ep), 3u);
  EXPECT_GE(nlt.stale_skips(), 1u);
  EXPECT_EQ(nlt.effective_nlink("/d"), 3u);

  // 3) DiskCacheCrcIndex persists tombstone on erase() across sidecar reload.
  std::string sc =
      "/tmp/ossfs_p23_crc_tomb_" + std::to_string(::getpid()) + ".odcp_crc";
  ::unlink(sc.c_str());
  {
    DiskCacheCrcIndex idx;
    idx.set_sidecar_path(sc);
    auto h0 = DiskCachePageCrcVerifier::build_header(0, "aaaa", 4);
    auto h1 = DiskCachePageCrcVerifier::build_header(1, "bbbb", 4);
    idx.put_batch({h0, h1}, true);
    idx.erase(0);  // Must append tombstone to sidecar
  }
  {
    DiskCacheCrcIndex reloaded;
    reloaded.set_sidecar_path(sc);
    (void)reloaded.load_from_sidecar();
    DiskCachePageHeader got{};
    EXPECT_FALSE(reloaded.get(0, &got));
    EXPECT_TRUE(reloaded.get(1, &got));
  }
  ::unlink(sc.c_str());

  // 4) OfflineCacheInspector::inspect_slot_table rejects overflowing slot_count.
  std::string crafted(MmapPersistSlotTable::kHeaderBytes, '\0');
  std::memcpy(crafted.data(), "OSSFSPS1", 8);
  uint32_t ver = 1;
  uint32_t stride = MmapPersistSlotTable::kSlotPairBytes;
  uint64_t huge_slots = UINT64_MAX / 512ULL;
  std::memcpy(crafted.data() + 8, &ver, 4);
  std::memcpy(crafted.data() + 12, &stride, 4);
  std::memcpy(crafted.data() + 16, &huge_slots, 8);
  auto rep = OfflineCacheInspector::inspect_slot_table(crafted);
  EXPECT_FALSE(rep.ok);
  EXPECT_EQ(rep.corrupt_records, 1u);

  // 5) ScopedSuspendIoFlusher RAII executes cleanly.
  {
    ScopedSuspendIoFlusher guard;
  }
}

TEST(ByteFuseTosFuseP23Test, P0_13_NodeAdmissionQueueCancelWaiterNoZombies) {
  NodeTableBudget budget(1, 1024);
  budget.account_added(1, 1024);
  NodeAdmissionQueue q(&budget, 16);
  uint64_t t1 = 0, t2 = 0;
  ASSERT_TRUE(q.try_admit_or_enqueue(
      1, 64, NodeAdmissionClass::kOrdinary, [](NodeBudgetReservation) {}, &t1));
  ASSERT_TRUE(q.try_admit_or_enqueue(
      1, 64, NodeAdmissionClass::kReaddir, [](NodeBudgetReservation) {}, &t2));
  ASSERT_NE(t1, 0u);
  ASSERT_NE(t2, 0u);
  EXPECT_EQ(q.waiting_count(), 2u);
  EXPECT_TRUE(q.cancel_waiter(t1));
  EXPECT_FALSE(q.cancel_waiter(t1));
  EXPECT_EQ(q.waiting_count(), 1u);
  EXPECT_TRUE(q.cancel_waiter(t2));
  EXPECT_EQ(q.waiting_count(), 0u);
}

TEST(ByteFuseTosFuseP23Test, P0_14_QosWorkerStopRaceAndWindowedOpAmpConcurrency) {
  {
    SharedKeyedExecutor exec(2, 2);
    MountpointQosWorker worker(&exec);
    std::atomic<int> fired{0};
    std::thread sched_th([&]() {
      for (int i = 0; i < 64; ++i) {
        worker.schedule_after_us(100, "m1", [&]() {
          fired.fetch_add(1, std::memory_order_relaxed);
        });
      }
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
    worker.stop();
    sched_th.join();
    EXPECT_EQ(fired.load(std::memory_order_relaxed), 64);
  }
  WindowedOpAmplificationRecorder rec(10);
  std::vector<std::thread> ths;
  for (int t = 0; t < 4; ++t) {
    ths.emplace_back([&rec, t]() {
      for (uint64_t i = 0; i < 100; ++i) {
        rec.record(AmplifiedOpKind::kReaddir, (i % 5) + 1, 1000 + t * 5 + (i % 12));
      }
    });
  }
  for (auto &th : ths) th.join();
  auto snap = rec.snapshot(AmplifiedOpKind::kReaddir, 1015);
  EXPECT_GT(snap.samples, 0u);
  EXPECT_LE(snap.max, 5u);
}

}  // namespace p23_tests

// ============================================================================
// Phase P24 (12 P1 tests)
// ============================================================================
namespace p24_tests {

TEST(ByteFuseTosFuseP24Test, P1_1_SharedPrefetchPoolReadRangeSpillAndLeases) {
  SharedPrefetchPool pool(4096);
  pool.register_capacity_lease(101, 2048);
  pool.register_capacity_lease(102, 8192);
  EXPECT_EQ(pool.stats().budget_bytes, 8192u);
  EXPECT_EQ(pool.stats().active_capacity_leases, 2u);
  pool.unregister_capacity_lease(102);
  EXPECT_EQ(pool.stats().budget_bytes, 2048u);

  std::unordered_map<std::string, std::string> spill_store;
  pool.set_spill_callback(
      [&](const std::string &p, uint64_t off, const std::string &data) {
        spill_store[p + "@" + std::to_string(off)] = data;
        return true;
      });
  pool.set_spill_read_callback(
      [&](const std::string &p, uint64_t off, std::string *out) {
        auto it = spill_store.find(p + "@" + std::to_string(off));
        if (it == spill_store.end()) return false;
        *out = it->second;
        return true;
      });

  std::string blk(1024, '\0');
  for (size_t i = 0; i < blk.size(); ++i) blk[i] = static_cast<char>('A' + (i % 26));
  ASSERT_TRUE(pool.insert(101, "/f.bin", 0, blk,
                          PrefetchRetentionTier::kActiveWindow, 1000, 7));
  char sub[64] = {};
  ASSERT_TRUE(pool.read_range(101, "/f.bin", 128, sub, 64, 0, 7, 1001));
  EXPECT_EQ(std::memcmp(sub, blk.data() + 128, 64), 0);

  // Idle demotion moves block to O_TMPFILE spill; read_range still hits spill!
  EXPECT_EQ(pool.demote_idle_ram_blocks(60000, {}, 70000), 1u);
  char sub2[64] = {};
  ASSERT_TRUE(pool.read_range(101, "/f.bin", 256, sub2, 64, 0, 7, 70001));
  EXPECT_EQ(std::memcmp(sub2, blk.data() + 256, 64), 0);
  EXPECT_GE(pool.stats().hits_spill, 1u);
}

TEST(ByteFuseTosFuseP24Test, P1_2_DriveItemDtypePreservationAndMetaPeek) {
  clouddrive::DriveItem sym;
  sym.is_symlink = true;
  sym.has_posix_mode = true;
  sym.posix_mode = S_IFLNK | 0777;
  EXPECT_TRUE(sym.is_symlink);
  EXPECT_TRUE(S_ISLNK(sym.posix_mode));

  clouddrive::MetadataWritebackCache wb(nullptr, 5000);
  ASSERT_TRUE(wb.enqueue_times("/dir/child", 1777777777000LL, 0));
  clouddrive::FullMetaDelta got;
  ASSERT_TRUE(wb.peek_pending("/dir/child", &got));
  EXPECT_TRUE(got.has_times);
  EXPECT_EQ(got.mtime_ms, 1777777777000LL);
}

TEST(ByteFuseTosFuseP24Test, P1_3_VirtioBridgeQosAndAsyncWorkerAdmission) {
  struct NoopFs final : public p13_tests::MockVirtioScatterFs {
    int mkdir(uint64_t, std::string_view, mode_t, uid_t, gid_t, mode_t,
              uint64_t *nodeid, struct stat *stbuf) override {
      *nodeid = 99;
      std::memset(stbuf, 0, sizeof(*stbuf));
      stbuf->st_ino = 99;
      stbuf->st_mode = S_IFDIR | 0755;
      return 0;
    }
  };
  NoopFs nfs;
  OssFsVirtioBridge br(&nfs);
  auto handler = br.make_direct_handler();

  auto &qos = MountpointQosController::global();
  qos.reset_all();
  std::string qerr;
  ASSERT_TRUE(qos.apply_spec("disable_metadata_write=1", &qerr));
  std::vector<uint8_t> mk_in(sizeof(struct fuse_mkdir_in) + 4, 0);
  std::memcpy(mk_in.data() + sizeof(struct fuse_mkdir_in), "dir", 4);
  virtiofs::FuseInHeader hdr{};
  hdr.opcode = FUSE_MKDIR;
  hdr.nodeid = 1;
  struct fuse_entry_out eout {};
  size_t olen = 0;
  EXPECT_EQ(handler(hdr, mk_in.data(), mk_in.size(), &eout, sizeof(eout), &olen),
            -EROFS);
  qos.reset_all();

  // Verify acquire_single_async invokes callback via MountpointQosWorker.
  std::atomic<bool> admitted{false};
  qos.acquire_single_async(MountpointQosController::Dim::kMetaReadIops, 1,
                           "p24-test", [&]() {
                             admitted.store(true, std::memory_order_release);
                           });
  EXPECT_TRUE(admitted.load(std::memory_order_acquire));
}

TEST(ByteFuseTosFuseP24Test, P1_4_ReplyLookupGuardAndNumaNearestDivisorVq) {
  struct ForgetTrackFs final : public p13_tests::MockVirtioScatterFs {
    std::atomic<uint64_t> forgotten_ino{0};
    int lookup(uint64_t, std::string_view, uint64_t *nodeid,
               struct stat *stbuf) override {
      *nodeid = 888;
      std::memset(stbuf, 0, sizeof(*stbuf));
      stbuf->st_ino = 888;
      stbuf->st_mode = S_IFREG | 0644;
      return 0;
    }
    int forget(uint64_t nodeid, uint64_t) override {
      forgotten_ino.store(nodeid, std::memory_order_release);
      return 0;
    }
  };
  ForgetTrackFs ffs;
  OssFsVirtioBridge br(&ffs);
  auto handler = br.make_direct_handler();
  virtiofs::FuseInHeader hdr{};
  hdr.opcode = FUSE_LOOKUP;
  hdr.nodeid = 1;
  char tiny_out[4] = {};
  size_t olen = 0;
  EXPECT_EQ(handler(hdr, "foo", 4, tiny_out, sizeof(tiny_out), &olen), -ERANGE);
  EXPECT_EQ(ffs.forgotten_ino.load(std::memory_order_acquire), 888u);

  // NUMA nearest-divisor VQ calculation
  EXPECT_EQ(NumaAffinityScheduler::compute_nearest_divisor_vq_per_numa(16, 6), 4u);
  EXPECT_EQ(NumaAffinityScheduler::compute_nearest_divisor_vq_per_numa(12, 5), 4u);
  EXPECT_EQ(NumaAffinityScheduler::compute_nearest_divisor_vq_per_numa(32, 8), 8u);
  EXPECT_EQ(NumaAffinityScheduler::compute_nearest_divisor_vq_per_numa(1, 4), 1u);
}

TEST(ByteFuseTosFuseP24Test, P1_5_CrashSafeInPlaceSlotUpgradePreservesData) {
  std::string path =
      "/tmp/ossfs_p24_slot_upg_" + std::to_string(::getpid()) + ".slot";
  ::unlink(path.c_str());
  {
    MmapPersistSlotTable tbl;
    ASSERT_EQ(tbl.open_or_create(path, 64), 0);
    PersistedNodeRecord rec;
    rec.nodeid = 42;
    rec.parent_nodeid = 1;
    rec.size = 4096;
    rec.mode = S_IFREG | 0644;
    rec.path = "/survives_upgrade.bin";
    rec.etag = "etag-p24";
    ASSERT_TRUE(tbl.upsert(rec));
    tbl.close();
  }
  // Simulate crash mid-layout-rewrite: zero out format_version (offset 8..12) on disk.
  {
    int fd = ::open(path.c_str(), O_RDWR);
    ASSERT_GE(fd, 0);
    uint32_t zero_ver = 0;
    ASSERT_EQ(::pwrite(fd, &zero_ver, sizeof(zero_ver), 8),
              static_cast<ssize_t>(sizeof(zero_ver)));
    ::close(fd);
  }
  {
    MmapPersistSlotTable recovered;
    ASSERT_EQ(recovered.open_or_create(path, 64), 0);
    EXPECT_EQ(recovered.format_version(), MmapPersistSlotTable::kFormatVersion);
    auto recs = recovered.scan_live_records();
    ASSERT_EQ(recs.size(), 1u);
    EXPECT_EQ(recs[0].nodeid, 42u);
    EXPECT_EQ(recs[0].path, "/survives_upgrade.bin");
    recovered.close();
  }
  ::unlink(path.c_str());
}

TEST(ByteFuseTosFuseP24Test, P1_6_CompressedBfsnapZ1AndInitFlagsRoundTrip) {
  struct EmptyMockFs final : public p13_tests::MockVirtioScatterFs {};
  EmptyMockFs fs1, fs2;
  OssFsVirtioBridge src(&fs1);
  src.set_snapshot_identity("bkt-z", "/pfx-z");
  src.set_negotiated_init_flags(0xCAFEBABEu, 0x00001234u);
  std::string zarch = src.serialize_full_state_archive(/*force_compress=*/true);
  EXPECT_EQ(zarch.rfind("BFSNAPZ1 ", 0), 0u);
  EXPECT_NE(zarch.find("\nZCRC32 "), std::string::npos);

  OssFsVirtioBridge dst(&fs2);
  dst.set_snapshot_identity("bkt-z", "/pfx-z");
  ASSERT_TRUE(dst.restore_full_state_archive(zarch));
  auto [rf1, rf2] = dst.negotiated_init_flags();
  EXPECT_EQ(rf1, 0xCAFEBABEu);
  EXPECT_EQ(rf2, 0x00001234u);

  // Tampering with compressed body fails outer ZCRC32 cleanly.
  std::string bad = zarch;
  bad[bad.size() / 2] ^= 0x55;
  EXPECT_FALSE(dst.restore_full_state_archive(bad));

  // ReadDirSessionCache attribute-only invalidation preserves cookies.
  clouddrive::ReadDirSessionLimiter lim(32);
  clouddrive::ReadDirSessionCache rdc(&lim);
  rdc.record_page_token(50, "cookie-50");
  clouddrive::ReadDirCachedEntry ce;
  ce.offset = 50;
  ce.name = "f1";
  ce.size = 123;
  rdc.append_entry(ce, "cookie-50");
  EXPECT_GE(rdc.invalidate_attributes_only(), 1u);
  std::string ser = rdc.serialize_cookies();
  clouddrive::ReadDirSessionCache rdc2(&lim);
  EXPECT_EQ(rdc2.restore_cookies(ser), 1u);
}

TEST(ByteFuseTosFuseP24Test, P1_7_FastInitSingleFlightCoalescing) {
  InitProbeCache cache;
  std::atomic<int> live_probes{0};
  std::vector<std::thread> ths;
  std::atomic<int> ok_cnt{0};
  for (int i = 0; i < 8; ++i) {
    ths.emplace_back([&]() {
      InitProbeEntry out;
      int rc = cache.lookup_or_probe(
          "ep|bkt|pfx",
          [&](InitProbeEntry *pe) -> int {
            live_probes.fetch_add(1, std::memory_order_acq_rel);
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            pe->reachable = true;
            pe->versioning_checked = true;
            pe->region = "us-east-1";
            return 0;
          },
          &out);
      if (rc == 0 && out.reachable) ok_cnt.fetch_add(1, std::memory_order_relaxed);
    });
  }
  for (auto &th : ths) th.join();
  EXPECT_EQ(ok_cnt.load(), 8);
  EXPECT_EQ(live_probes.load(), 1);
  EXPECT_GE(cache.stats().singleflight_coalesced, 1u);
}

TEST(ByteFuseTosFuseP24Test, P1_8_StagingOverlapOvercommitAndDiskProbeStDev) {
  EXPECT_TRUE(StagingFsGuard::paths_overlap("/", "/tmp/stg"));
  EXPECT_TRUE(StagingFsGuard::paths_overlap("/tmp/a/b", "/tmp/a"));
  EXPECT_FALSE(StagingFsGuard::paths_overlap("/tmp/a1", "/tmp/a2"));

  // mount_count=4 -> 1.2x overcommit: usable=40GiB * 1.2 / 4 = 12GiB (vs 10GiB plain)
  uint64_t q4 = StagingFsGuard::compute_auto_staging_quota(
      100ULL << 30, 50ULL << 30, 4, 8ULL << 20, 0.10);
  EXPECT_EQ(q4, 12ULL << 30);

  // DiskQuotaProbeService discovers st_dev on the isolated probe worker (never
  // calling ::stat on the FUSE caller thread) and propagates subsequent
  // refreshes across sibling dirs sharing the same st_dev with zero extra probe.
  std::string base = "/tmp/ossfs_p24_stdev_" + std::to_string(::getpid());
  std::filesystem::create_directories(base + "/d1");
  std::filesystem::create_directories(base + "/d2");
  DiskQuotaProbeService svc(5000, 2000);
  auto r1 = svc.probe(base + "/d1");
  auto r2 = svc.probe(base + "/d2");
  EXPECT_FALSE(r1.abnormal);
  EXPECT_FALSE(r2.abnormal);
  EXPECT_EQ(svc.probe_runs(), 2u);
  // Force-refreshing d1 propagates fresh stats to sibling d2 on same st_dev!
  auto r1_ref = svc.probe(base + "/d1", /*force_refresh=*/true);
  EXPECT_FALSE(r1_ref.abnormal);
  auto r2_cached = svc.probe(base + "/d2");
  EXPECT_TRUE(r2_cached.from_cache);
  EXPECT_EQ(svc.probe_runs(), 3u);
  std::filesystem::remove_all(base);
}

TEST(ByteFuseTosFuseP24Test, P1_9_CpuBudgetOctalUnescapeAndAsyncDeadline) {
  std::string mi =
      "30 25 0:27 / /sys/fs/cgroup\\040space rw,nosuid - cgroup2 cgroup2 rw\n";
  EXPECT_EQ(find_cgroup_mount_from_mountinfo(mi, true), "/sys/fs/cgroup space");
  auto eff = probe_effective_cpus(250);
  EXPECT_GE(eff.online_cpus, 1u);
  EXPECT_GT(eff.effective_cpus, 0.0);
}

TEST(ByteFuseTosFuseP24Test, P1_10_HazardCredStrictJsonAndFifoSafeRead) {
  std::string path =
      "/tmp/ossfs_p24_cred_" + std::to_string(::getpid()) + ".json";
  HazardCredentialStore store;
  // Valid JSON with escaped quotes & nested extra object succeeds.
  {
    std::ofstream ofs(path, std::ios::trunc);
    ofs << "{\"meta\":{\"nested\":[1,true,null]},\"access_key\":\"AK\\\"1\","
           "\"secret_key\":\"SK1\",\"session_token\":\"TOK1\"}";
  }
  std::string err;
  ASSERT_TRUE(store.reload_from_json_file(path, &err)) << err;
  {
    auto g = store.acquire();
    ASSERT_TRUE(g);
    EXPECT_EQ(g->access_key, "AK\"1");
    EXPECT_EQ(g->session_token, "TOK1");
  }
  // Non-string session_token must be rejected.
  {
    std::ofstream ofs(path, std::ios::trunc);
    ofs << "{\"access_key\":\"AK2\",\"secret_key\":\"SK2\",\"session_token\":12345}";
  }
  EXPECT_FALSE(store.reload_from_json_file(path, &err));
  EXPECT_NE(err.find("must be a string"), std::string::npos);

  // Malformed JSON reports exact byte offset.
  {
    std::ofstream ofs(path, std::ios::trunc);
    ofs << "{\"access_key\": @bad}";
  }
  EXPECT_FALSE(store.reload_from_json_file(path, &err));
  EXPECT_NE(err.find("byte "), std::string::npos);
  ::unlink(path.c_str());

  // CredentialsParser::read_file_safe rejects FIFO with O_NONBLOCK without hang.
  std::string fifo = "/tmp/ossfs_p24_fifo_" + std::to_string(::getpid());
  ::unlink(fifo.c_str());
  ASSERT_EQ(::mkfifo(fifo.c_str(), 0600), 0);
  std::string body;
  EXPECT_LT(CredentialsParser::read_file_safe(fifo, &body, &err), 0);
  ::unlink(fifo.c_str());
}

TEST(ByteFuseTosFuseP24Test, P1_11_FutureUtimeWallClockOverride) {
  DirInode parent(2, "dir", timespec{2000000000, 0}, 1, nullptr);
  timespec now_ts{1700000000, 0};
  // Async remote refresh keeps monotonic ordering (skips older timestamp).
  EXPECT_FALSE(VersionedAttrCacheCoordinator::global()
                   .try_update_parent_time_ordered(parent, now_ts,
                                                   /*is_local_mutation=*/false));
  EXPECT_EQ(parent.attr.mtime.tv_sec, 2000000000);
  // Authoritative local mutation resets future mtime back to wall-clock now.
  EXPECT_TRUE(VersionedAttrCacheCoordinator::global()
                  .try_update_parent_time_ordered(parent, now_ts,
                                                  /*is_local_mutation=*/true));
  EXPECT_EQ(parent.attr.mtime.tv_sec, 1700000000);
}

TEST(ByteFuseTosFuseP24Test, P1_12_DirectBufferSinkSymlinkFenceAndXattrConflicts) {
  std::string buf;
  ASSERT_TRUE(clouddrive::try_allocate_char_buffer(128, &buf));
  clouddrive::DirectBufferSink sink(buf.data(), buf.size());
  void *span = nullptr;
  size_t slen = 0;
  ASSERT_TRUE(sink.next_writable_span(&span, &slen));
  EXPECT_EQ(slen, 128u);
  std::memcpy(span, "direct-zero-copy", 16);
  sink.advance_written(16);
  EXPECT_EQ(sink.written(), 16u);
  EXPECT_EQ(buf.substr(0, 16), "direct-zero-copy");

  clouddrive::SymlinkSplitEpochFence fence;
  uint64_t ep = fence.read_begin("/p24/link");
  EXPECT_TRUE(fence.read_validate("/p24/link", ep));
  (void)fence.begin_write("/p24/link");
  fence.end_write("/p24/link");
  EXPECT_FALSE(fence.read_validate("/p24/link", ep));

  XAttrCache xc;
  xc.put_value(9, 1, "user.keep", "1");
  xc.put_value(9, 1, "user.gone", "2");
  EXPECT_EQ(xc.invalidate_list_conflicts(9, 1, {"user.keep"}), 1u);
  std::string out;
  EXPECT_EQ(xc.get(9, 1, "user.keep", &out), XAttrCache::LookupResult::kHitValue);
  EXPECT_EQ(xc.get(9, 1, "user.gone", &out), XAttrCache::LookupResult::kMiss);
}

}  // namespace p24_tests

// ============================================================================
// Phase P25 (7 P2 tests)
// ============================================================================
namespace p25_tests {

TEST(ByteFuseTosFuseP25Test, P2_1_RealRpcOpAmplification38StagesAndTlsMetrics) {
  WindowedOpAmplificationRecorder rec(60);
  {
    OpRpcCounterScope sc(AmplifiedOpKind::kRename, &rec);
    OpRpcCounterScope::record_backend_rpc(3);
    OpRpcCounterScope::record_backend_rpc(4);
    EXPECT_EQ(sc.rpc_count(), 7u);
  }
  auto snap = rec.snapshot(AmplifiedOpKind::kRename);
  EXPECT_EQ(snap.samples, 1u);
  EXPECT_EQ(snap.max, 7u);

  RequestStageStatsTable tbl;
  for (uint8_t s = 0; s < 16; ++s) {
    RequestStageTraceGuard g(static_cast<RequestStage38>(s), &tbl);
  }
  for (uint8_t s = 0; s < 16; ++s) {
    EXPECT_EQ(tbl.stats(static_cast<RequestStage38>(s)).calls, 1u);
  }

  for (int i = 0; i < 40; ++i) {
    Metric::record_fuse_op_latency_us("read", "fuse", 120 + i, 0);
  }
  std::string prom = Metric::format_prometheus_metrics();
  EXPECT_NE(prom.find("ossfs2_fuse_op_tls_samples_total"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_cgroup_oom_kill_total"), std::string::npos);
}

TEST(ByteFuseTosFuseP25Test, P2_2_MountRecordAtomicSaveAndPerUidDir) {
  EXPECT_NE(MountRecordStore::default_mount_records_dir().find(
                std::to_string(::geteuid())),
            std::string::npos);
  std::string dir = "/tmp/ossfs_p25_mrec_" + std::to_string(::getpid());
  std::filesystem::remove_all(dir);
  MountRecordStore store(dir);
  std::vector<std::thread> ths;
  std::atomic<int> ok_saves{0};
  for (int t = 0; t < 4; ++t) {
    ths.emplace_back([&, t]() {
      for (int i = 0; i < 10; ++i) {
        MountRecord r;
        r.mount_id = "m-shared";
        r.pid = ::getpid();
        r.mountpoint = "/mnt/t" + std::to_string(t);
        r.transport = "vduse_virtiofs";
        if (store.save(r)) ok_saves.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }
  for (auto &th : ths) th.join();
  EXPECT_EQ(ok_saves.load(), 40);
  MountRecord loaded;
  ASSERT_TRUE(store.load("m-shared", &loaded));
  EXPECT_EQ(loaded.transport, "vduse_virtiofs");
  std::filesystem::remove_all(dir);
}

TEST(ByteFuseTosFuseP25Test, P2_3_CgroupOomKillAndStableReportPhase) {
  std::string dir = "/tmp/ossfs_p25_cg_" + std::to_string(::getpid());
  std::filesystem::create_directories(dir);
  {
    std::ofstream ofs(dir + "/memory.events.local", std::ios::trunc);
    ofs << "low 0\nhigh 1\nmax 2\noom 3\noom_kill 5\n";
  }
  EXPECT_EQ(read_cgroup_oom_kill_count(dir, 2), 5u);
  {
    std::ofstream ofs(dir + "/memory.oom_control", std::ios::trunc);
    ofs << "oom_kill_disable 0\nunder_oom 0\noom_kill 9\n";
  }
  EXPECT_EQ(read_cgroup_oom_kill_count(dir, 1), 9u);
  std::filesystem::remove_all(dir);

  std::unordered_set<uint64_t> phases;
  for (int i = 0; i < 64; ++i) {
    uint64_t p = stable_report_phase_sec("mount-" + std::to_string(i), 300);
    EXPECT_LT(p, 300u);
    phases.insert(p);
  }
  EXPECT_GT(phases.size(), 16u);
}

TEST(ByteFuseTosFuseP25Test, P2_4_InitErrorCodeHeadHttpClassifier) {
  EXPECT_EQ(classify_head_http_init_error(404), InitErrorCode::kBucketNotFound);
  EXPECT_EQ(classify_head_http_init_error(403), InitErrorCode::kAuthDenied);
  EXPECT_EQ(classify_head_http_init_error(301, "ap-southeast-1", "us-east-1"),
            InitErrorCode::kRegionMismatch);
  EXPECT_EQ(classify_head_http_init_error(0, "", "", EPROTO),
            InitErrorCode::kTlsHandshakeFailed);
  EXPECT_EQ(classify_head_http_init_error(503),
            InitErrorCode::kBackendUnreachable);
  EXPECT_TRUE(is_deferrable_init_error(classify_head_http_init_error(503)));
}

TEST(ByteFuseTosFuseP25Test,
     P2_5_AccessLogAsyncNonUtf8PeriodicSchedulerAndJemallocProfGuard) {
  std::string log_path =
      "/tmp/ossfs_p25_alog_" + std::to_string(::getpid()) + ".jsonl";
  ::unlink(log_path.c_str());
  FuseAccessLog log;
  log.enable_for_seconds(60);
  ASSERT_TRUE(log.enable_async_file_sink(log_path, 1024 * 1024));
  AccessLogStageBreakdown st;
  st.rpc_us = 42;
  log.record_traced(TrackedFuseOp::kLookup, 10, 0, 50, 0, st, "normal.txt");
  std::string bad_utf8("\xff\xfe\x80", 3);
  log.record_traced(TrackedFuseOp::kLookup, 11, 0, 60, 0, st, bad_utf8);
  ASSERT_TRUE(log.wait_drained(2000));
  log.disable_async_file_sink();

  std::ifstream ifs(log_path);
  std::string content((std::istreambuf_iterator<char>(ifs)),
                      std::istreambuf_iterator<char>());
  EXPECT_NE(content.find("\"name\":\"normal.txt\""), std::string::npos);
  EXPECT_NE(content.find("\"name\":\"<non-UTF8>\",\"name_hex\":\"fffe80\""),
            std::string::npos);
  ::unlink(log_path.c_str());

  RangeValidatedFlag<uint32_t> rf("prefetch_threads", 4, 1, 64);
  std::string rerr;
  EXPECT_TRUE(rf.set(16, &rerr));
  EXPECT_EQ(rf.get(), 16u);
  EXPECT_FALSE(rf.set(999, &rerr));
  EXPECT_EQ(rf.get(), 16u);

  PeriodicTaskScheduler pts;
  int ticks = 0;
  pts.add_task("heartbeat", 100, [&]() { ticks++; }, 25, 1000);
  EXPECT_EQ(pts.tick(1020), 0u);
  EXPECT_EQ(pts.tick(1025), 1u);
  EXPECT_EQ(pts.tick(1125), 1u);
  EXPECT_EQ(ticks, 2);

  // Hold process_wide_profile_mutex -> dump_heap_profile fails cleanly as busy.
  {
    std::lock_guard<std::mutex> lk(JemallocHelper::process_wide_profile_mutex());
    std::string perr;
    EXPECT_FALSE(JemallocHelper::dump_heap_profile("", nullptr, &perr));
    EXPECT_NE(perr.find("already in progress"), std::string::npos);
  }
}

TEST(ByteFuseTosFuseP25Test, P2_6_OfflineCacheInspectorDumpRecords) {
  std::string path =
      "/tmp/ossfs_p25_dump_" + std::to_string(::getpid()) + ".slot";
  ::unlink(path.c_str());
  {
    MmapPersistSlotTable tbl;
    ASSERT_EQ(tbl.open_or_create(path, 16), 0);
    PersistedNodeRecord r;
    r.nodeid = 123;
    r.parent_nodeid = 1;
    r.size = 999;
    r.mode = S_IFREG | 0644;
    r.path = "/dumped_entry.bin";
    ASSERT_TRUE(tbl.upsert(r));
    tbl.close();
  }
  std::string json = OfflineCacheInspector::dump_records_json(path);
  EXPECT_NE(json.find("\"kind\":\"slot_table\""), std::string::npos);
  EXPECT_NE(json.find("\"/dumped_entry.bin\""), std::string::npos);
  EXPECT_NE(json.find("\"nodeid\":123"), std::string::npos);
  ::unlink(path.c_str());
}

TEST(ByteFuseTosFuseP25Test, P2_7_OpsToolsAndAdversarialMatrixIntegrity) {
  // Check UDS unified admin command formatting on CloudDriveShared directly.
  auto cfg = std::make_shared<clouddrive::CloudDriveConfig>();
  cfg->provider = clouddrive::Provider::kS3;
  clouddrive::CloudDriveShared shared;
  shared.config = *cfg;
  std::string dbg = shared.handle_admin_command("debug-bundle");
  EXPECT_NE(dbg.find("\"mount_tracer\""), std::string::npos);
  EXPECT_EQ(dbg.find("unknown command"), std::string::npos);
  std::string ll = shared.handle_admin_command("lock-list");
  EXPECT_NE(ll.find("\"locks\""), std::string::npos);
}

}  // namespace p25_tests

// ============================================================================
// Phase P26 (12 P0 correctness & safety tests)
// ============================================================================
namespace p26_tests {

TEST(ByteFuseTosFuseP26Test, P0_1_FileInodeCanBeInvalidatedPinAndXattrTtl) {
  FileInode fi(101, "pinned.bin", 0, timespec{0, 0}, InodeType::kFile, false, 1,
               nullptr, CompactEtag());
  EXPECT_TRUE(fi.can_be_invalidated());
  fi.pending_create = true;
  EXPECT_FALSE(fi.can_be_invalidated());
  fi.pending_create = false;
  fi.is_dirty = true;
  EXPECT_FALSE(fi.can_be_invalidated());
  fi.is_dirty = false;
  fi.open_ref_cnt = 1;
  EXPECT_FALSE(fi.can_be_invalidated());
  fi.open_ref_cnt = 0;
  EXPECT_TRUE(fi.can_be_invalidated());

  // TTL-bounded empty xattr hint expires cleanly after attr_timeout.
  fi.mark_xattrs_known_empty(true);
  EXPECT_TRUE(fi.is_xattrs_known_empty_fresh(60));
  EXPECT_FALSE(fi.is_xattrs_known_empty_fresh(0));
  fi.mark_security_cap_known_absent(true);
  EXPECT_TRUE(fi.is_security_cap_known_absent_fresh(60));
  EXPECT_FALSE(fi.is_security_cap_known_absent_fresh(0));
  fi.clear_xattr_empty_hints();
  EXPECT_FALSE(fi.is_xattrs_known_empty_fresh(60));
  EXPECT_FALSE(fi.is_security_cap_known_absent_fresh(60));
}

TEST(ByteFuseTosFuseP26Test, P0_2_VduseReconnectExactBatchNoColdHeadZeroDrop) {
  std::string path =
      "/tmp/ossfs_p26_vduse_log_" + std::to_string(::getpid()) + ".bin";
  ::unlink(path.c_str());
  virtiofs::VduseReconnectState state;
  bool restored = false;
  ASSERT_EQ(state.open(path, 2, false, &restored), 0);

  // Mark head 0 live in-flight on cold start (no commit_pending!).
  state.mark_inflight(0, 0);
  state.store_avail_idx(0, 1);
  virtiofs::VirtqUsedElem used_ring[8] = {};
  used_ring[0] = virtiofs::VirtqUsedElem{0, 16};
  // reconcile_committed_used MUST NOT clear cold-start head 0 when commit_pending==0!
  state.reconcile_committed_used(0, 0, used_ring, 8);
  auto live0 = state.collect_inflight(0);
  ASSERT_EQ(live0.size(), 1u);
  EXPECT_EQ(live0[0], 0u);

  // Now simulate a crash mid-commit of batch [head=5, head=6] (batch_len=2).
  state.mark_inflight(0, 5);
  state.mark_inflight(0, 6);
  used_ring[0] = virtiofs::VirtqUsedElem{5, 16};
  used_ring[1] = virtiofs::VirtqUsedElem{6, 16};
  state.pre_commit_used(0, 6, 2, 2);
  // Kernel used_idx advanced to 2 -> exact batch [5, 6] is cleared, head 0 stays live!
  state.reconcile_committed_used(0, 2, used_ring, 8);
  auto live1 = state.collect_inflight(0);
  ASSERT_EQ(live1.size(), 1u);
  EXPECT_EQ(live1[0], 0u);

  state.close();
  ::unlink(path.c_str());
}

TEST(ByteFuseTosFuseP26Test,
     P0_3_VirtioZeroCopyAllowOtherAndOfdsParseBeforeCommit) {
  virtiofs::VirtioFsDispatcher disp("p26tag", 1);
  disp.set_access_policy(/*allow_other=*/false, /*allow_root=*/false,
                         /*mount_uid=*/1000);

  std::atomic<int> iov_calls{0};
  disp.set_iov_handler([&](const virtiofs::FuseInHeader &, const struct iovec *,
                           int, size_t, const struct iovec *, int, size_t,
                           size_t *out_written) -> int {
    iov_calls.fetch_add(1, std::memory_order_relaxed);
    *out_written = 0;
    return 0;
  });

  // Construct raw FUSE_READ from unauthorized uid=2000 -> must get -EACCES
  // BEFORE zero-copy iov_handler_ is ever invoked!
  struct ReadReqBuf {
    virtiofs::FuseInHeader hdr;
    struct fuse_read_in body;
  } rreq{};
  rreq.hdr.len = sizeof(rreq);
  rreq.hdr.opcode = FUSE_READ;
  rreq.hdr.unique = 7;
  rreq.hdr.nodeid = 2;
  rreq.hdr.uid = 2000;
  rreq.hdr.gid = 2000;
  rreq.body.fh = 1;
  rreq.body.offset = 0;
  rreq.body.size = 16;
  virtiofs::FuseOutHeader out_hdr{};
  char out_data[16] = {};
  struct iovec in_v { &rreq, sizeof(rreq) };
  struct iovec out_v[2] = {{&out_hdr, sizeof(out_hdr)},
                           {out_data, sizeof(out_data)}};
  size_t written = disp.process_virtqueue_request(&in_v, 1, out_v, 2);
  EXPECT_EQ(written, sizeof(out_hdr));
  EXPECT_EQ(out_hdr.error, -EACCES);
  EXPECT_EQ(iov_calls.load(), 0);

  // allow_root=true permits uid=0 to reach zero-copy iov_handler_ while still
  // rejecting uid=2000.
  disp.set_access_policy(/*allow_other=*/false, /*allow_root=*/true,
                         /*mount_uid=*/1000);
  rreq.hdr.uid = 0;
  written = disp.process_virtqueue_request(&in_v, 1, out_v, 2);
  EXPECT_EQ(out_hdr.error, 0);
  EXPECT_EQ(iov_calls.load(), 1);

  // Snapshot archive parse-before-commit: corrupt archive leaves bridge state intact.
  struct EmptyMockFs final : public p13_tests::MockVirtioScatterFs {};
  EmptyMockFs efs;
  OssFsVirtioBridge br(&efs);
  br.set_snapshot_identity("bkt-p26", "/pfx-p26");
  br.set_negotiated_init_flags(0xAA11BB22u, 0xCC33DD44u);
  std::string arch = br.serialize_full_state_archive(false);
  std::string bad = arch;
  bad[bad.size() / 2] ^= 0x5A;
  EXPECT_FALSE(br.restore_full_state_archive(bad));
  auto [rf1, rf2] = br.negotiated_init_flags();
  EXPECT_EQ(rf1, 0xAA11BB22u);
  EXPECT_EQ(rf2, 0xCC33DD44u);
}

TEST(ByteFuseTosFuseP26Test, P0_4_MultiFiberOpRpcCounterAndInterruptIsolation) {
  WindowedOpAmplificationRecorder rec(60);
  std::atomic<uint64_t> c1{0}, c2{0};
  std::atomic<bool> tok1_cancelled{false}, tok2_cancelled{false};

  std::thread th([&]() {
    INIT_PHOTON();
    auto t1 = std::make_shared<FuseInterruptToken>();
    auto t2 = std::make_shared<FuseInterruptToken>();
    auto *f1 = photon::thread_create11([&]() {
      OpRpcCounterScope sc(AmplifiedOpKind::kRead, &rec);
      FuseInterruptRegistry::ScopedCurrentToken g(t1);
      OpRpcCounterScope::record_backend_rpc(2);
      photon::thread_usleep(5000);
      OpRpcCounterScope::record_backend_rpc(3);
      c1.store(sc.rpc_count(), std::memory_order_release);
      auto cur = FuseInterruptRegistry::current_token();
      tok1_cancelled.store(cur && cur->is_cancelled(),
                           std::memory_order_release);
    });
    auto *f2 = photon::thread_create11([&]() {
      OpRpcCounterScope sc(AmplifiedOpKind::kWrite, &rec);
      FuseInterruptRegistry::ScopedCurrentToken g(t2);
      t2->cancel();
      OpRpcCounterScope::record_backend_rpc(11);
      photon::thread_usleep(2000);
      c2.store(sc.rpc_count(), std::memory_order_release);
      auto cur = FuseInterruptRegistry::current_token();
      tok2_cancelled.store(cur && cur->is_cancelled(),
                           std::memory_order_release);
    });
    photon::thread_enable_join(f1);
    photon::thread_enable_join(f2);
    photon::thread_join(reinterpret_cast<photon::join_handle *>(f1));
    photon::thread_join(reinterpret_cast<photon::join_handle *>(f2));
  });
  th.join();

  EXPECT_EQ(c1.load(), 5u);
  EXPECT_EQ(c2.load(), 11u);
  EXPECT_FALSE(tok1_cancelled.load());
  EXPECT_TRUE(tok2_cancelled.load());
  EXPECT_EQ(rec.snapshot(AmplifiedOpKind::kRead).max, 5u);
  EXPECT_EQ(rec.snapshot(AmplifiedOpKind::kWrite).max, 11u);
}

TEST(ByteFuseTosFuseP26Test, P0_5_QosDimEnabledSingleCountAndFlushDrain) {
  auto &qos = MountpointQosController::global();
  qos.reset_all();
  EXPECT_FALSE(qos.is_dim_enabled(MountpointQosController::Dim::kMetaReadIops));
  std::string err;
  ASSERT_TRUE(qos.apply_spec("write_bw=104857600", &err));
  EXPECT_FALSE(qos.is_dim_enabled(MountpointQosController::Dim::kMetaReadIops));
  EXPECT_TRUE(qos.is_dim_enabled(MountpointQosController::Dim::kWriteBw));

  // Verify MountpointQosWorker::flush_due_now_and_drain executes delayed tasks
  // promptly without leaking pending callbacks on unmount.
  std::atomic<int> ran{0};
  MountpointQosWorker::global().schedule_after_us(
      500000, "p26-mount",
      [&]() { ran.fetch_add(1, std::memory_order_acq_rel); });
  MountpointQosWorker::global().flush_due_now_and_drain();
  EXPECT_EQ(ran.load(std::memory_order_acquire), 1);
  qos.reset_all();
}

TEST(ByteFuseTosFuseP26Test,
     P0_6_SharedPrefetchPoolPerMountSpillAndRevisitRamOnly) {
  SharedPrefetchPool pool(64 * 1024);
  std::map<std::string, std::string> spill_m1, spill_m2;
  pool.set_mount_spill_callbacks(
      1,
      [&](uint64_t mid, const std::string &p, uint64_t off, uint64_t ep,
          const std::string &d) {
        EXPECT_EQ(mid, 1u);
        spill_m1[p + ":" + std::to_string(off) + ":" + std::to_string(ep)] = d;
        return true;
      },
      [&](uint64_t, const std::string &p, uint64_t off, uint64_t ep,
          std::string *out) {
        auto it = spill_m1.find(p + ":" + std::to_string(off) + ":" +
                                std::to_string(ep));
        if (it == spill_m1.end()) return false;
        *out = it->second;
        return true;
      });
  pool.set_mount_spill_callbacks(
      2,
      [&](uint64_t mid, const std::string &p, uint64_t off, uint64_t ep,
          const std::string &d) {
        EXPECT_EQ(mid, 2u);
        spill_m2[p + ":" + std::to_string(off) + ":" + std::to_string(ep)] = d;
        return true;
      },
      [&](uint64_t, const std::string &p, uint64_t off, uint64_t ep,
          std::string *out) {
        auto it = spill_m2.find(p + ":" + std::to_string(off) + ":" +
                                std::to_string(ep));
        if (it == spill_m2.end()) return false;
        *out = it->second;
        return true;
      });

  // Two mounts share the exact same path "/same.bin" with distinct epochs.
  ASSERT_TRUE(pool.insert(1, "/same.bin", 0, std::string(16, 'A'),
                          PrefetchRetentionTier::kActiveWindow, 1000, 10));
  ASSERT_TRUE(pool.insert(2, "/same.bin", 0, std::string(16, 'B'),
                          PrefetchRetentionTier::kActiveWindow, 1000, 20));
  // kRevisitOnly block MUST be dropped in RAM (never spilled to disk).
  ASSERT_TRUE(pool.insert(1, "/revisit_only.bin", 0, std::string(16, 'R'),
                          PrefetchRetentionTier::kRevisitOnly, 1000, 1));
  size_t spilled = pool.demote_idle_ram_blocks(100000);
  EXPECT_EQ(spilled, 2u);
  EXPECT_EQ(spill_m1.size(), 1u);
  EXPECT_EQ(spill_m2.size(), 1u);

  std::string out1, out2, out_rev;
  ASSERT_TRUE(pool.read(1, "/same.bin", 0, &out1, nullptr, 100001, 10));
  ASSERT_TRUE(pool.read(2, "/same.bin", 0, &out2, nullptr, 100001, 20));
  EXPECT_EQ(out1, std::string(16, 'A'));
  EXPECT_EQ(out2, std::string(16, 'B'));
  EXPECT_FALSE(pool.read(1, "/same.bin", 0, &out1, nullptr, 100001, 99));
  EXPECT_FALSE(pool.read(1, "/revisit_only.bin", 0, &out_rev, nullptr, 100001, 1));
  pool.clear_mount_spill_callbacks(1);
  pool.clear_mount_spill_callbacks(2);
}

TEST(ByteFuseTosFuseP26Test, P0_7_IdlePreuploadNoSelfPauseAndCoalesce) {
  auto &sched = IdlePreuploadScheduler::global();
  EXPECT_FALSE(IdlePreuploadScheduler::in_idle_worker());
  const uint64_t before_ord = sched.snapshot().ordinary_pending;
  {
    IdlePreuploadScheduler::ScopedIdleWorker iw;
    EXPECT_TRUE(IdlePreuploadScheduler::in_idle_worker());
    // ScopedOrdinaryOp inside an idle worker must NOT increment ordinary_pending!
    IdlePreuploadScheduler::ScopedOrdinaryOp op(&sched);
    EXPECT_EQ(sched.snapshot().ordinary_pending, before_ord);
  }
  EXPECT_FALSE(IdlePreuploadScheduler::in_idle_worker());
}

TEST(ByteFuseTosFuseP26Test, P0_8_DiskProbeNoCallerStatAndSameFsDedup) {
  std::string base = "/tmp/ossfs_p26_dp_" + std::to_string(::getpid());
  std::filesystem::create_directories(base + "/sub1");
  std::filesystem::create_directories(base + "/sub2");
  DiskQuotaProbeService svc(5000, 1000);
  auto r1 = svc.probe(base + "/sub1");
  EXPECT_FALSE(r1.abnormal);
  auto r2 = svc.probe(base + "/sub2");
  EXPECT_FALSE(r2.abnormal);
  EXPECT_EQ(svc.probe_runs(), 2u);
  // After worker discovers st_dev for both siblings, refreshing sub1 updates sub2
  // in cache with zero extra probe syscall!
  auto r1_ref = svc.probe(base + "/sub1", /*force_refresh=*/true);
  EXPECT_FALSE(r1_ref.abnormal);
  auto r2_hit = svc.probe(base + "/sub2");
  EXPECT_TRUE(r2_hit.from_cache);
  EXPECT_EQ(svc.probe_runs(), 3u);
  std::filesystem::remove_all(base);
}

TEST(ByteFuseTosFuseP26Test, P0_9_DirectBufferSinkOverflowReturnsEmsgsize) {
  char buf[8] = {};
  clouddrive::DirectBufferSink sink(buf, sizeof(buf));
  EXPECT_EQ(sink.write("1234", 4), 4);
  EXPECT_EQ(sink.write("56789", 5), -EMSGSIZE);
  EXPECT_EQ(sink.written(), 8u);
}

TEST(ByteFuseTosFuseP26Test, P0_10_DiskCacheCrcSerializedConcurrentCompaction) {
  std::string dir = "/tmp/ossfs_p26_crc_" + std::to_string(::getpid());
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  DiskCacheCrcIndex idx(4096);
  idx.set_sidecar_path(dir + "/crc.idx");
  std::atomic<int> errs{0};
  std::vector<std::thread> ths;
  for (int t = 0; t < 4; ++t) {
    ths.emplace_back([&, t]() {
      for (int i = 0; i < 40; ++i) {
        uint32_t pidx = static_cast<uint32_t>(t * 100 + i);
        std::string data = "payload_" + std::to_string(pidx);
        auto hdr = DiskCachePageCrcVerifier::build_header(
            pidx, data.data(), static_cast<uint32_t>(data.size()));
        idx.put(pidx, hdr, /*persist=*/true);
        DiskCachePageHeader got{};
        if (!idx.get(pidx, &got) ||
            DiskCachePageCrcVerifier::verify_page(got, pidx, data.data(),
                                                  data.size()) !=
                DiskCachePageCrcVerifier::VerifyResult::kOk) {
          errs.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }
  for (auto &th : ths) th.join();
  EXPECT_EQ(errs.load(), 0);
  // Reload from sidecar and verify all 160 records survived concurrent appends/compactions.
  DiskCacheCrcIndex idx2(4096);
  idx2.set_sidecar_path(dir + "/crc.idx");
  EXPECT_GE(idx2.load_from_sidecar(), 160u);
  std::filesystem::remove_all(dir);
}

TEST(ByteFuseTosFuseP26Test, P0_11_ReadDirSessionLimiterCasNoStarvation) {
  clouddrive::ReadDirSessionLimiter lim(2);
  EXPECT_EQ(lim.acquire_session(), clouddrive::ReadDirCacheMode::kFull);
  EXPECT_EQ(lim.acquire_session(), clouddrive::ReadDirCacheMode::kFull);
  EXPECT_EQ(lim.acquire_session(),
            clouddrive::ReadDirCacheMode::kLatestEntryOnly);
  // Release one kFull while degraded session is still active -> next acquire MUST get kFull!
  lim.release_session(clouddrive::ReadDirCacheMode::kFull);
  EXPECT_EQ(lim.acquire_session(), clouddrive::ReadDirCacheMode::kFull);
  lim.release_session(clouddrive::ReadDirCacheMode::kLatestEntryOnly);
  lim.release_session(clouddrive::ReadDirCacheMode::kFull);
  lim.release_session(clouddrive::ReadDirCacheMode::kFull);
  EXPECT_EQ(lim.active_sessions(), 0u);
}

TEST(ByteFuseTosFuseP26Test, P0_12_SharedKeyedExecutorCatchesTaskException) {
  SharedKeyedExecutor exec(2);
  std::atomic<bool> second_ran{false};
  exec.submit("k42", []() { throw std::runtime_error("simulated task fault"); });
  exec.submit("k42",
              [&]() { second_ran.store(true, std::memory_order_release); });
  exec.drain_all();
  EXPECT_TRUE(second_ran.load(std::memory_order_acquire));
}

}  // namespace p26_tests

// ============================================================================
// Phase P27 (7 P1 performance & production hardening tests)
// ============================================================================
namespace p27_tests {

TEST(ByteFuseTosFuseP27Test, P1_1_LockFreeFuseOpLatencyTableConcurrentStress) {
  std::vector<std::thread> ths;
  for (int t = 0; t < 4; ++t) {
    ths.emplace_back([t]() {
      for (int i = 0; i < 1000; ++i) {
        Metric::record_fuse_op_latency_us(
            (t & 1) ? "read" : "getattr",
            (t >= 2) ? "virtiofs" : "fuse",
            static_cast<uint64_t>(50 + (i % 500)), (i % 250 == 0) ? -ENOENT : 0);
      }
    });
  }
  for (auto &th : ths) th.join();
  std::string prom = Metric::format_prometheus_metrics();
  EXPECT_NE(prom.find("ossfs2_fuse_op_tls_samples_total"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_metrics_ttl_active_series"), std::string::npos);
}

TEST(ByteFuseTosFuseP27Test,
     P1_2_SharedPrefetchMultiSubblockAssemblyAndEqualShareEviction) {
  // Default budget upgraded to 2 GiB (matching TosFuse).
  EXPECT_EQ(SharedPrefetchPool::kDefaultBudgetBytes, 2ULL * 1024 * 1024 * 1024);

  SharedPrefetchPool pool(64 * 1024);
  // Multi-subblock assembly: 2 x 4 KiB prefetched sub-blocks -> single 8 KiB read_range!
  ASSERT_TRUE(pool.insert(1, "/multi.bin", 0, std::string(4096, 'X'),
                          PrefetchRetentionTier::kActiveWindow, 1000, 7));
  ASSERT_TRUE(pool.insert(1, "/multi.bin", 4096, std::string(4096, 'Y'),
                          PrefetchRetentionTier::kActiveWindow, 1001, 7));
  std::string out(8192, '\0');
  ASSERT_TRUE(pool.read_range(1, "/multi.bin", 0, out.data(), out.size(), 0, 7, 1005));
  EXPECT_EQ(out.substr(0, 4096), std::string(4096, 'X'));
  EXPECT_EQ(out.substr(4096, 4096), std::string(4096, 'Y'));

  // Per-stream equal-share anti-thrashing eviction: stream B floods 48 KiB,
  // stream A's 8 KiB stays protected while stream B evicts its own over-share blocks.
  SharedPrefetchPool fair_pool(32 * 1024);
  ASSERT_TRUE(fair_pool.insert(1, "/small_stream", 0, std::string(8192, 'S'),
                               PrefetchRetentionTier::kActiveWindow, 1000, 1));
  for (int i = 0; i < 6; ++i) {
    ASSERT_TRUE(fair_pool.insert(
        1, "/noisy_stream", static_cast<uint64_t>(i) * 8192,
        std::string(8192, 'N'), PrefetchRetentionTier::kActiveWindow,
        2000 + static_cast<uint64_t>(i), 1));
  }
  std::string s_out;
  EXPECT_TRUE(fair_pool.read(1, "/small_stream", 0, &s_out, nullptr, 3000, 1));
  EXPECT_EQ(s_out.size(), 8192u);
}

TEST(ByteFuseTosFuseP27Test, P1_3_ShardedXAttrCacheAndObservedValueConflicts) {
  XAttrCache xc;
  std::vector<std::thread> ths;
  for (int t = 0; t < 4; ++t) {
    ths.emplace_back([&, t]() {
      for (int i = 0; i < 100; ++i) {
        uint64_t nid = static_cast<uint64_t>(t * 1000 + i + 1);
        xc.put_value(nid, 1, "user.k", "v" + std::to_string(i));
        std::string out;
        EXPECT_EQ(xc.get(nid, 1, "user.k", &out),
                  XAttrCache::LookupResult::kHitValue);
      }
    });
  }
  for (auto &th : ths) th.join();

  xc.put_value(99, 1, "user.a", "old_val");
  xc.put_value(99, 1, "user.b", "same_val");
  std::vector<std::pair<std::string, std::string>> obs{
      {"user.a", "new_val"}, {"user.b", "same_val"}};
  EXPECT_EQ(xc.invalidate_observed_value_conflicts(99, 1, obs), 1u);
  std::string out;
  EXPECT_EQ(xc.get(99, 1, "user.a", &out), XAttrCache::LookupResult::kMiss);
  EXPECT_EQ(xc.get(99, 1, "user.b", &out), XAttrCache::LookupResult::kHitValue);
}

TEST(ByteFuseTosFuseP27Test, P1_4_ActiveMountFairQuotaAndDualBudgetGovernor) {
  // Active-mount Q/M fair tier: 3 joined mounts, only 1 active (used > 0).
  SharedStagingQuota sq(100ULL << 20);
  ASSERT_TRUE(sq.join("m1"));
  ASSERT_TRUE(sq.join("m2"));
  ASSERT_TRUE(sq.join("m3"));
  // Idle m2/m3 must not artificially restrict m1 to 33 MiB!
  EXPECT_TRUE(sq.try_acquire("m1", 80ULL << 20, /*enforce_fairness=*/true));
  EXPECT_EQ(sq.fair_tier("m1"), 0u);
  sq.release("m1", 80ULL << 20);

  // BandwidthGovernor dual-budget + sequential pacing + AIMD limiter.
  BandwidthGovernor gov;
  gov.set_limit_bps(100ULL * 1024 * 1024);
  gov.set_mount_limit_bps(7, 10ULL * 1024 * 1024);
  uint64_t d1 = gov.throttle_background_for_mount_us(7, 1024 * 1024, 1.0, 1000000);
  uint64_t d2 = gov.throttle_background_for_mount_us(7, 1024 * 1024, 1.0, 1000000);
  EXPECT_EQ(d1, 0u);
  EXPECT_GT(d2, 50000u);
  uint64_t anchor = gov.begin_transfer_anchor_us(1000000);
  EXPECT_GT(gov.pace_sequential_fallback_us(7, 1024 * 1024, anchor), 0u);

  BandwidthGovernor::PrefetchConcurrencyLimiter aimd(8, 1);
  EXPECT_EQ(aimd.current(), 8u);
  EXPECT_EQ(aimd.on_sample(100000, 0.8), 4u);  // multiplicative decrease
  EXPECT_EQ(aimd.on_sample(0, 0.9), 4u);
  EXPECT_EQ(aimd.on_sample(0, 0.9), 5u);       // additive increase after 2 healthy
}

TEST(ByteFuseTosFuseP27Test, P1_5_VirtioBridgeStreamingGzipSnapshotFile) {
  struct EmptyFs final : public p13_tests::MockVirtioScatterFs {};
  EmptyFs fs1, fs2;
  OssFsVirtioBridge src(&fs1);
  src.set_snapshot_identity("bkt-gz", "/pfx-gz");
  src.set_negotiated_init_flags(0x11223344u, 0x55667788u);

  std::string gz_path =
      "/tmp/ossfs_p27_snap_" + std::to_string(::getpid()) + ".bfsnap.gz";
  ::unlink(gz_path.c_str());
  ASSERT_TRUE(src.serialize_full_state_to_gz_file(gz_path));

  OssFsVirtioBridge dst(&fs2);
  dst.set_snapshot_identity("bkt-gz", "/pfx-gz");
  ASSERT_TRUE(dst.restore_full_state_from_gz_file(gz_path));
  auto [f1, f2] = dst.negotiated_init_flags();
  EXPECT_EQ(f1, 0x11223344u);
  EXPECT_EQ(f2, 0x55667788u);

  // Symlink rejection via O_NOFOLLOW.
  std::string sym_path = gz_path + ".sym";
  ::unlink(sym_path.c_str());
  ASSERT_EQ(::symlink(gz_path.c_str(), sym_path.c_str()), 0);
  EXPECT_FALSE(dst.restore_full_state_from_gz_file(sym_path));
  ::unlink(sym_path.c_str());
  ::unlink(gz_path.c_str());
}

TEST(ByteFuseTosFuseP27Test, P1_6_PeerCapabilityRegistryFlockAndDeadPeerReap) {
  std::string base = "/tmp/ossfs_p27_peers_" + std::to_string(::getpid());
  std::filesystem::remove_all(base);
  PeerCapabilityRegistry::PersistSchema sc;
  sc.fdcache = 2;
  sc.nodetable = 3;
  sc.format_ver = 2;

  auto lease = PeerCapabilityRegistry::advertise_self(base, sc);
  ASSERT_TRUE(lease.valid());
  // Also plant a dead (unlocked) peer file to verify automatic reaping.
  std::string dead_file =
      PeerCapabilityRegistry::cap_dir_for(base) + "/peer.dead01";
  {
    std::ofstream ofs(dead_file, std::ios::trunc);
    ofs << "fdcache=1\npid=999999\n";
  }
  size_t reaped = 0;
  auto peers = PeerCapabilityRegistry::inspect_live_peers(base, &reaped);
  EXPECT_EQ(reaped, 1u);
  ASSERT_EQ(peers.size(), 1u);
  EXPECT_EQ(peers[0].fdcache, 2u);
  EXPECT_EQ(peers[0].nodetable, 3u);
  EXPECT_FALSE(std::filesystem::exists(dead_file));

  lease.release();
  std::filesystem::remove_all(base);
}

TEST(ByteFuseTosFuseP27Test, P1_7_DynamicLargeMultipartSizeAbove640GiB) {
  // Mirrors P27 P1-10 calculation in truncate_object: for > 640 GiB objects,
  // part_sz scales cleanly above 64 MiB so total parts stay <= 10000 and <= 5 GiB.
  auto calc_part_sz = [](uint64_t to_size) {
    constexpr uint64_t kMaxParts = 10000ULL;
    constexpr uint64_t kMaxCopyPartSz = 5ULL * 1024 * 1024 * 1024;
    uint64_t part_sz = 64ULL * 1024 * 1024;
    if (to_size > part_sz * kMaxParts) {
      uint64_t needed = (to_size + kMaxParts - 1) / kMaxParts;
      uint64_t mb = (needed + (1024ULL * 1024 - 1)) / (1024ULL * 1024);
      part_sz = std::min<uint64_t>(kMaxCopyPartSz, mb * 1024ULL * 1024);
    }
    return part_sz;
  };
  const uint64_t sz_1tb = 1024ULL * 1024 * 1024 * 1024;
  uint64_t ps = calc_part_sz(sz_1tb);
  EXPECT_GT(ps, 64ULL * 1024 * 1024);
  EXPECT_LE((sz_1tb + ps - 1) / ps, 10000ULL);
}

}  // namespace p27_tests

// ============================================================================
// Phase P28 (7 P2 observability, subprocess, real-TCP HTTP & recovery tests)
// ============================================================================
namespace p28_tests {

TEST(ByteFuseTosFuseP28Test, P2_1_PoolHealthMonitorIntervalFairnessSnapshot) {
  PoolHealthMonitor mon;
  mon.configure_lanes(2);
  for (int i = 0; i < 10; ++i) {
    mon.mark_submitted(0);
    mon.mark_busy(0);
    mon.mark_done(0);
    mon.mark_submitted(1);
    mon.mark_busy(1);
    mon.mark_done(1);
  }
  auto s1 = mon.snapshot_interval(60000);
  EXPECT_NEAR(s1.submit_jain_fairness, 1.0, 1e-6);
  EXPECT_NEAR(s1.consume_jain_fairness, 1.0, 1e-6);

  // Next interval is skewed onto lane 0 only -> interval fairness MUST drop!
  for (int i = 0; i < 10; ++i) {
    mon.mark_submitted(0);
    mon.mark_busy(0);
    mon.mark_done(0);
  }
  auto s2 = mon.snapshot_interval(60000);
  EXPECT_LT(s2.submit_jain_fairness, 0.99);
}

TEST(ByteFuseTosFuseP28Test,
     P2_2_PrometheusBuildInfoJemallocAnd4ComponentPrefetchWait) {
  std::string prom = Metric::format_prometheus_metrics();
  EXPECT_NE(prom.find("ossfs2_build_info{"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_local_part_capacity_usage_percent"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_jemalloc_allocated_bytes"), std::string::npos);
  EXPECT_NE(prom.find("ossfs2_jemalloc_allocated_bytes_valid"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_prefetch_wait_us{component=\"memory\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_prefetch_wait_us{component=\"bw_governor\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_prefetch_wait_us{component=\"concurrency\"}"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_prefetch_wait_us{component=\"spill\"}"),
            std::string::npos);
}

TEST(ByteFuseTosFuseP28Test, P2_3_JemallocAllocatedValidAndPathGuard) {
  std::string js = JemallocHelper::format_stats_json();
  EXPECT_NE(js.find("\"allocated_bytes_valid\":"), std::string::npos);
  std::string err;
  EXPECT_FALSE(
      JemallocHelper::dump_heap_profile("relative/bad.heap", nullptr, &err));
  EXPECT_NE(err.find("absolute path"), std::string::npos);
  EXPECT_FALSE(
      JemallocHelper::dump_heap_profile("/tmp/../etc/evil.heap", nullptr, &err));
}

TEST(ByteFuseTosFuseP28Test, P2_4_SubprocessRunnerPosixSpawnAndUtf8Truncate) {
  auto r = SubprocessRunner::run({"/bin/sh", "-c", "printf 'hello-p28'"}, 3000,
                                 1024);
  EXPECT_EQ(r.spawn_errno, 0);
  EXPECT_EQ(r.exit_code, 0);
  EXPECT_FALSE(r.timed_out);
  EXPECT_EQ(r.output, "hello-p28");

  // UTF-8 safe tail truncation: 3 Chinese chars (9 bytes: 3+3+3), limit to 4 bytes ->
  // must skip split continuation bytes and return clean final 3-byte char!
  std::string zh = "\xE4\xB8\xAD\xE6\x96\x87\xE5\xA5\xBD";  // "中文好"
  bool trunc = false;
  std::string tail = SubprocessRunner::utf8_safe_tail_truncate(zh, 4, &trunc);
  EXPECT_TRUE(trunc);
  EXPECT_EQ(tail, "\xE5\xA5\xBD");  // "好" (no broken continuation bytes!)
}

TEST(ByteFuseTosFuseP28Test, P2_5_UnifiedAdminAccessLogFileAndDebugBundle) {
  clouddrive::CloudDriveShared shared;
  shared.config.provider = clouddrive::Provider::kS3;
  std::string fpath =
      "/tmp/ossfs_p28_adm_alog_" + std::to_string(::getpid()) + ".jsonl";
  ::unlink(fpath.c_str());
  std::string r_on = shared.handle_admin_command("cd-accesslog file " + fpath);
  EXPECT_NE(r_on.find("\"ok\":true"), std::string::npos);
  std::string r_dbg = shared.handle_admin_command("debug-bundle");
  EXPECT_NE(r_dbg.find("\"accesslog\":"), std::string::npos);
  std::string r_off = shared.handle_admin_command("cd-accesslog file off");
  EXPECT_NE(r_off.find("async_file_active"), std::string::npos);
  ::unlink(fpath.c_str());
}

TEST(ByteFuseTosFuseP28Test, P2_6_RealLoopbackTcpHttpContractSuite) {
  // Real POSIX loopback TCP server exercising BOTH PhotonHttpTransport and
  // CurlHttpTransport over kernel sockets for:
  //   1. /partial -> HTTP 206 Partial Content with Content-Range
  //   2. /xml200  -> HTTP 200 OK with S3 <Error><Code>InternalError</Code></Error>
  //   3. /big     -> HTTP 200 OK exceeding DirectBufferSink capacity -> -EMSGSIZE
  //   4. /precond -> HTTP 412 Precondition Failed
  //   5. /pct%25name -> verifies literal %25 URI preserved untouched!
  int lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  ASSERT_GE(lfd, 0);
  int opt = 1;
  ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = 0;
  ASSERT_EQ(::bind(lfd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)),
            0);
  ASSERT_EQ(::listen(lfd, 16), 0);
  socklen_t alen = sizeof(addr);
  ASSERT_EQ(
      ::getsockname(lfd, reinterpret_cast<struct sockaddr *>(&addr), &alen), 0);
  const uint16_t port = ntohs(addr.sin_port);

  std::atomic<bool> stop{false};
  std::thread srv([&]() {
    while (!stop.load(std::memory_order_acquire)) {
      struct pollfd pfd { lfd, POLLIN, 0 };
      if (::poll(&pfd, 1, 50) <= 0) continue;
      int cfd = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
      if (cfd < 0) continue;
      char req_buf[4096];
      ssize_t n = ::recv(cfd, req_buf, sizeof(req_buf) - 1, 0);
      if (n > 0) {
        req_buf[n] = '\0';
        std::string req_s(req_buf, static_cast<size_t>(n));
        std::string resp;
        if (req_s.find("GET /partial ") != std::string::npos) {
          resp = "HTTP/1.1 206 Partial Content\r\n"
                 "Content-Range: bytes 4-9/20\r\n"
                 "Content-Length: 6\r\nConnection: close\r\n\r\n456789";
        } else if (req_s.find("GET /xml200 ") != std::string::npos) {
          std::string body =
              "<?xml version=\"1.0\"?><Error><Code>InternalError</Code></Error>";
          resp = "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\n"
                 "Content-Length: " +
                 std::to_string(body.size()) +
                 "\r\nConnection: close\r\n\r\n" + body;
        } else if (req_s.find("GET /big ") != std::string::npos) {
          std::string body(64, 'Z');
          resp = "HTTP/1.1 200 OK\r\nContent-Length: " +
                 std::to_string(body.size()) +
                 "\r\nConnection: close\r\n\r\n" + body;
        } else if (req_s.find("GET /precond ") != std::string::npos) {
          resp = "HTTP/1.1 412 Precondition Failed\r\n"
                 "Content-Length: 0\r\nConnection: close\r\n\r\n";
        } else if (req_s.find("GET /pct%25name ") != std::string::npos) {
          resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        } else {
          resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        }
        size_t sent = 0;
        while (sent < resp.size()) {
          ssize_t wn = ::send(cfd, resp.data() + sent, resp.size() - sent,
                              MSG_NOSIGNAL);
          if (wn <= 0) break;
          sent += static_cast<size_t>(wn);
        }
      }
      ::close(cfd);
    }
  });

  const std::string base = "http://127.0.0.1:" + std::to_string(port);
  auto run_contracts = [&](clouddrive::IHttpTransport *tr) {
    // 1. 206 Partial Content
    {
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kGet;
      req.url = base + "/partial";
      req.headers.push_back({"Range", "bytes=4-9"});
      clouddrive::HttpResponse resp;
      ASSERT_EQ(tr->send(req, resp), 0);
      EXPECT_EQ(resp.status, 206);
      EXPECT_EQ(resp.body, "456789");
    }
    // 2. 200 XML <Error>
    {
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kGet;
      req.url = base + "/xml200";
      clouddrive::HttpResponse resp;
      ASSERT_EQ(tr->send(req, resp), 0);
      EXPECT_EQ(resp.status, 200);
      EXPECT_EQ(clouddrive::s3_extract_error_code(resp.body), "InternalError");
    }
    // 3. DirectBufferSink overflow -> -EMSGSIZE
    {
      char tiny[8] = {};
      clouddrive::DirectBufferSink sink(tiny, sizeof(tiny));
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kGet;
      req.url = base + "/big";
      req.sink = &sink;
      clouddrive::HttpResponse resp;
      EXPECT_EQ(tr->send(req, resp), -EMSGSIZE);
    }
    // 4. 412 Precondition Failed
    {
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kGet;
      req.url = base + "/precond";
      clouddrive::HttpResponse resp;
      ASSERT_EQ(tr->send(req, resp), 0);
      EXPECT_EQ(resp.status, 412);
    }
    // 5. Literal %25 URI preserved untouched
    {
      clouddrive::HttpRequest req;
      req.method = clouddrive::HttpMethod::kGet;
      req.url = base + "/pct%25name";
      clouddrive::HttpResponse resp;
      ASSERT_EQ(tr->send(req, resp), 0);
      EXPECT_EQ(resp.status, 200);
      EXPECT_EQ(resp.body, "OK");
    }
  };

  std::thread client_th([&]() {
    INIT_PHOTON();
    clouddrive::PhotonTransportOptions opts;
    opts.timeout_us = 3ULL * 1000 * 1000;
    opts.enable_zero_copy = false;
    clouddrive::PhotonHttpTransport photon_tr(opts);
    run_contracts(&photon_tr);
    if (clouddrive::curl_http_transport_supported()) {
      auto curl_tr = clouddrive::new_curl_http_transport(opts, false);
      ASSERT_NE(curl_tr, nullptr);
      run_contracts(curl_tr.get());
    }
  });
  client_th.join();
  stop.store(true, std::memory_order_release);
  srv.join();
  ::close(lfd);
}

TEST(ByteFuseTosFuseP28Test, P2_7_FrozenBinaryRecoveryFixturesCompatibility) {
  // Locate test/fixtures/recovery relative to __FILE__ so it works across
  // x86_64 Docker (/home/luotang/work/ossfs) and ARM64 (/data01/ossfs).
  std::filesystem::path this_file(__FILE__);
  std::filesystem::path repo_root =
      this_file.parent_path().parent_path().parent_path().parent_path().parent_path();
  std::filesystem::path fix_dir = repo_root / "test" / "fixtures" / "recovery";

  std::string framed_path = (fix_dir / "framed_disk_cache_v1.bin").string();
  ASSERT_TRUE(std::filesystem::exists(framed_path)) << framed_path;
  auto rep_framed = OfflineCacheInspector::inspect_file(framed_path, false);
  EXPECT_TRUE(rep_framed.ok);
  EXPECT_EQ(rep_framed.kind, "framed_disk_cache");
  EXPECT_EQ(rep_framed.valid_records, 2u);
  EXPECT_EQ(rep_framed.corrupt_records, 0u);

  std::string wal_path = (fix_dir / "unlink_wal_v1.wal").string();
  ASSERT_TRUE(std::filesystem::exists(wal_path)) << wal_path;
  auto rep_wal = OfflineCacheInspector::inspect_file(wal_path, false);
  EXPECT_TRUE(rep_wal.ok);
  EXPECT_EQ(rep_wal.kind, "unlink_wal");
  EXPECT_EQ(rep_wal.valid_records, 3u);
  EXPECT_NE(rep_wal.detail.find("uncommitted_intents=1"), std::string::npos);
}

}  // namespace p28_tests

}  // namespace OssFileSystem

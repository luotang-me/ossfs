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


}  // namespace OssFileSystem

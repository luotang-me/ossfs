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

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "oss/clouddrive/cd_api.h"
#include "oss/clouddrive/cd_crypt.h"
#include "oss/clouddrive/cd_http.h"
#include "oss/clouddrive/cd_journal.h"
#include "oss/clouddrive/cd_oauth.h"
#include "oss/clouddrive/cd_read_cache.h"
#include "oss/clouddrive/cd_s3.h"
#include "oss/clouddrive/cd_store.h"
#include "oss/clouddrive/cd_util.h"

namespace OssFileSystem {
namespace clouddrive {
namespace {

class MemoryUploadSource : public UploadSource {
 public:
  explicit MemoryUploadSource(std::string data) : data_(std::move(data)) {}
  uint64_t size() const override {
    return data_.size();
  }
  ssize_t pread(void *buf, size_t n, uint64_t offset) override {
    if (offset > data_.size()) return -EINVAL;
    size_t avail = std::min<size_t>(n, data_.size() - static_cast<size_t>(offset));
    if (avail > 0) std::memcpy(buf, data_.data() + offset, avail);
    return static_cast<ssize_t>(avail);
  }

 private:
  std::string data_;
};

class StringResponseSink : public ResponseSink {
 public:
  void reset() override {
    buf_.clear();
  }
  ssize_t write(const void *buf, size_t n) override {
    buf_.append(static_cast<const char *>(buf), n);
    return static_cast<ssize_t>(n);
  }
  const std::string &data() const {
    return buf_;
  }

 private:
  std::string buf_;
};

// Full in-memory S3 mock transport that verifies AWS Signature V4 on every
// request and supports CRUD, Range GET, If-None-Match 304, ListObjectsV2,
// CopyObject, Multipart Upload, and Batch Delete (?delete).
class MockS3Transport : public IHttpTransport {
 public:
  struct StoredObject {
    std::string body;
    std::string etag;
    std::string content_type = "application/octet-stream";
    std::map<std::string, std::string> user_meta;
    std::string last_modified_http = "Fri, 18 Dec 2026 08:00:00 GMT";
    std::string last_modified_iso = "2026-12-18T08:00:00.000Z";
  };

  struct MultipartSession {
    std::string key;
    std::map<int, std::pair<std::string, std::string>> parts;  // part -> (etag, data)
    std::map<std::string, std::string> user_meta;
  };

  MockS3Transport(std::string bucket, std::string access_key,
                  std::string secret_key, std::string region = "us-east-1")
      : bucket_(std::move(bucket)),
        access_key_(std::move(access_key)),
        secret_key_(std::move(secret_key)),
        region_(std::move(region)) {}

  void set_fail_host(std::string host_hdr, int status_or_neg_errno) {
    std::lock_guard<std::mutex> lk(mu_);
    fail_hosts_[std::move(host_hdr)] = status_or_neg_errno;
  }

  void set_fail_part_number(int part_num) {
    std::lock_guard<std::mutex> lk(mu_);
    fail_part_number_ = part_num;
  }

  std::map<std::string, int> host_request_counts() const {
    std::lock_guard<std::mutex> lk(mu_);
    return host_counts_;
  }

  std::map<std::string, StoredObject> snapshot_objects() const {
    std::lock_guard<std::mutex> lk(mu_);
    return objects_;
  }

  size_t active_multipart_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return uploads_.size();
  }

  int send(HttpRequest &req, HttpResponse &resp) override {
    resp.clear();
    // Parse URL: scheme://host_hdr/path?query
    size_t scheme_end = req.url.find("://");
    if (scheme_end == std::string::npos) return -EINVAL;
    size_t auth_start = scheme_end + 3;
    size_t path_start = req.url.find('/', auth_start);
    std::string host_hdr = (path_start == std::string::npos)
                               ? req.url.substr(auth_start)
                               : req.url.substr(auth_start, path_start - auth_start);
    std::string path_and_query =
        (path_start == std::string::npos) ? "/" : req.url.substr(path_start);
    size_t qpos = path_and_query.find('?');
    std::string raw_path = (qpos == std::string::npos)
                               ? path_and_query
                               : path_and_query.substr(0, qpos);
    std::string raw_query =
        (qpos == std::string::npos) ? "" : path_and_query.substr(qpos + 1);

    // Collect body bytes.
    std::string body = req.body;
    if (req.body_source && req.body_size > 0) {
      body.resize(static_cast<size_t>(req.body_size));
      ssize_t n = req.body_source->pread(&body[0], static_cast<size_t>(req.body_size),
                                         req.body_offset);
      if (n != static_cast<ssize_t>(req.body_size)) return -EIO;
    }

    auto find_hdr = [&](std::string_view name) -> std::string {
      for (const auto &h : req.headers) {
        if (ascii_equals_ignore_case(h.name, name)) return h.value;
      }
      return {};
    };

    // Parse query parameters.
    std::vector<std::pair<std::string, std::string>> qparams;
    std::map<std::string, std::string> qmap;
    {
      size_t p = 0;
      while (p < raw_query.size()) {
        size_t amp = raw_query.find('&', p);
        std::string_view pair = (amp == std::string::npos)
                                    ? std::string_view(raw_query).substr(p)
                                    : std::string_view(raw_query).substr(p, amp - p);
        size_t eq = pair.find('=');
        std::string k = s3_url_decode(
            eq == std::string_view::npos ? pair : pair.substr(0, eq), false);
        std::string v = (eq == std::string_view::npos)
                            ? ""
                            : s3_url_decode(pair.substr(eq + 1), false);
        qparams.emplace_back(k, v);
        qmap[k] = v;
        if (amp == std::string::npos) break;
        p = amp + 1;
      }
    }

    // Verify AWS Signature V4 strictly!
    {
      std::string got_auth = find_hdr("Authorization");
      std::string amz_date = find_hdr("x-amz-date");
      std::string payload_sha = find_hdr("x-amz-content-sha256");
      if (got_auth.empty() || amz_date.empty() || payload_sha.empty()) {
        resp.status = 403;
        resp.body = "<Error><Code>AccessDenied</Code></Error>";
        return 0;
      }
      if (payload_sha != "UNSIGNED-PAYLOAD" &&
          payload_sha != s3_sha256_hex(body)) {
        resp.status = 400;
        resp.body = "<Error><Code>XAmzContentSHA256Mismatch</Code></Error>";
        return 0;
      }
      S3SigV4Input verify_in;
      verify_in.method = http_method_name(req.method);
      verify_in.host_hdr = host_hdr;
      verify_in.canonical_uri = raw_path;
      verify_in.query_params = qparams;
      verify_in.extra_headers = req.headers;
      verify_in.payload_sha256 = payload_sha;
      verify_in.access_key = access_key_;
      verify_in.secret_key = secret_key_;
      verify_in.session_token = find_hdr("x-amz-security-token");
      verify_in.region = region_;
      verify_in.amz_date = amz_date;
      S3SigV4Output expected;
      if (!s3_sign_v4(verify_in, &expected) ||
          expected.authorization != got_auth) {
        resp.status = 403;
        resp.body = "<Error><Code>SignatureDoesNotMatch</Code></Error>";
        return 0;
      }
    }

    std::lock_guard<std::mutex> lk(mu_);
    host_counts_[host_hdr]++;
    auto fit = fail_hosts_.find(host_hdr);
    if (fit != fail_hosts_.end()) {
      if (fit->second < 0) return fit->second;
      resp.status = fit->second;
      resp.body = "<Error><Code>ServiceUnavailable</Code></Error>";
      return 0;
    }

    // Extract bucket and object key (path-style).
    std::string prefix = "/" + bucket_;
    if (raw_path != prefix &&
        raw_path.compare(0, prefix.size() + 1, prefix + "/") != 0) {
      resp.status = 404;
      resp.body = "<Error><Code>NoSuchBucket</Code></Error>";
      return 0;
    }
    const bool bucket_only = (raw_path == prefix || raw_path == prefix + "/");
    std::string key =
        bucket_only ? "" : s3_url_decode(raw_path.substr(prefix.size() + 1), false);

    // HEAD /<bucket>
    if (bucket_only && req.method == HttpMethod::kHead) {
      resp.status = 200;
      return 0;
    }

    // POST /<bucket>?delete=
    if (bucket_only && req.method == HttpMethod::kPost && qmap.count("delete")) {
      std::string md5_hdr = find_hdr("Content-MD5");
      if (md5_hdr.empty() || md5_hdr != s3_md5_base64(body)) {
        resp.status = 400;
        resp.body = "<Error><Code>InvalidDigest</Code></Error>";
        return 0;
      }
      size_t cur = 0;
      while (true) {
        size_t ks = body.find("<Key>", cur);
        if (ks == std::string::npos) break;
        size_t ke = body.find("</Key>", ks + 5);
        if (ke == std::string::npos) break;
        std::string dk = s3_xml_unescape(body.substr(ks + 5, ke - (ks + 5)));
        objects_.erase(dk);
        cur = ke + 6;
      }
      resp.status = 200;
      resp.body = "<?xml version=\"1.0\"?><DeleteResult></DeleteResult>";
      return 0;
    }

    // GET /<bucket>?list-type=2
    if (bucket_only && req.method == HttpMethod::kGet &&
        qmap["list-type"] == "2") {
      std::string pfx = qmap["prefix"];
      std::string delim = qmap["delimiter"];
      std::string cont = qmap["continuation-token"];
      size_t max_keys = 1000;
      if (!qmap["max-keys"].empty()) {
        max_keys = static_cast<size_t>(std::stoull(qmap["max-keys"]));
      }

      std::vector<std::pair<std::string, StoredObject>> matched_objs;
      std::set<std::string> matched_prefixes;
      for (const auto &kv : objects_) {
        if (!pfx.empty() &&
            (kv.first.size() < pfx.size() ||
             kv.first.compare(0, pfx.size(), pfx) != 0)) {
          continue;
        }
        if (!delim.empty()) {
          size_t dpos = kv.first.find(delim, pfx.size());
          if (dpos != std::string::npos) {
            matched_prefixes.insert(kv.first.substr(0, dpos + delim.size()));
            continue;
          }
        }
        matched_objs.push_back(kv);
      }

      // Combine objects and prefixes into paginated stream.
      struct ListItem {
        bool is_prefix = false;
        std::string sort_key;
        StoredObject obj;
      };
      std::vector<ListItem> all;
      for (const auto &kv : matched_objs) {
        all.push_back({false, kv.first, kv.second});
      }
      for (const auto &cp : matched_prefixes) {
        all.push_back({true, cp, {}});
      }
      std::sort(all.begin(), all.end(),
                [](const ListItem &a, const ListItem &b) {
                  return a.sort_key < b.sort_key;
                });

      size_t start_idx = 0;
      if (!cont.empty()) {
        start_idx = static_cast<size_t>(std::stoull(cont));
      }
      size_t end_idx = std::min(all.size(), start_idx + max_keys);
      bool truncated = end_idx < all.size();

      std::string xml =
          "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult>"
          "<Name>" +
          s3_xml_escape(bucket_) + "</Name><EncodingType>url</EncodingType>"
          "<KeyCount>" +
          std::to_string(end_idx - start_idx) + "</KeyCount><IsTruncated>" +
          std::string(truncated ? "true" : "false") + "</IsTruncated>";
      if (truncated) {
        xml += "<NextContinuationToken>" + std::to_string(end_idx) +
               "</NextContinuationToken>";
      }
      for (size_t i = start_idx; i < end_idx; i++) {
        if (all[i].is_prefix) {
          xml += "<CommonPrefixes><Prefix>" +
                 s3_xml_escape(url_encode(all[i].sort_key, true)) +
                 "</Prefix></CommonPrefixes>";
        } else {
          xml += "<Contents><Key>" +
                 s3_xml_escape(url_encode(all[i].sort_key, true)) +
                 "</Key><LastModified>" + all[i].obj.last_modified_iso +
                 "</LastModified><ETag>&quot;" + all[i].obj.etag +
                 "&quot;</ETag><Size>" + std::to_string(all[i].obj.body.size()) +
                 "</Size></Contents>";
        }
      }
      xml += "</ListBucketResult>";
      resp.status = 200;
      resp.body = std::move(xml);
      return 0;
    }

    // Multipart: POST /<bucket>/<key>?uploads=
    if (!bucket_only && req.method == HttpMethod::kPost &&
        qmap.count("uploads")) {
      std::string uid = "uid-" + std::to_string(++next_upload_id_);
      MultipartSession sess;
      sess.key = key;
      for (const auto &h : req.headers) {
        std::string ln = to_lower_ascii(h.name);
        if (ln.compare(0, 11, "x-amz-meta-") == 0) {
          sess.user_meta[ln] = h.value;
        }
      }
      uploads_[uid] = std::move(sess);
      resp.status = 200;
      resp.body = "<InitiateMultipartUploadResult><UploadId>" + uid +
                  "</UploadId></InitiateMultipartUploadResult>";
      return 0;
    }

    // Multipart: PUT /<bucket>/<key>?partNumber=N&uploadId=UID
    if (!bucket_only && req.method == HttpMethod::kPut &&
        qmap.count("partNumber") && qmap.count("uploadId")) {
      int pnum = std::stoi(qmap["partNumber"]);
      if (fail_part_number_ > 0 && pnum == fail_part_number_) {
        resp.status = 400;
        resp.body = "<Error><Code>InvalidPart</Code></Error>";
        return 0;
      }
      auto it = uploads_.find(qmap["uploadId"]);
      if (it == uploads_.end()) {
        resp.status = 404;
        resp.body = "<Error><Code>NoSuchUpload</Code></Error>";
        return 0;
      }
      MemoryUploadSource msrc(body);
      std::string md5;
      compute_md5_hex(&msrc, 0, body.size(), &md5);
      it->second.parts[pnum] = {md5, body};
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"" + md5 + "\""});
      return 0;
    }

    // Multipart: POST /<bucket>/<key>?uploadId=UID (Complete)
    if (!bucket_only && req.method == HttpMethod::kPost &&
        qmap.count("uploadId")) {
      auto it = uploads_.find(qmap["uploadId"]);
      if (it == uploads_.end()) {
        resp.status = 404;
        resp.body = "<Error><Code>NoSuchUpload</Code></Error>";
        return 0;
      }
      std::string combined;
      for (const auto &pkv : it->second.parts) {
        combined += pkv.second.second;
      }
      std::string final_etag =
          "mp-" + std::to_string(it->second.parts.size()) + "-" +
          std::to_string(combined.size());
      StoredObject obj;
      obj.body = std::move(combined);
      obj.etag = final_etag;
      obj.user_meta = it->second.user_meta;
      objects_[key] = std::move(obj);
      uploads_.erase(it);
      resp.status = 200;
      resp.body = "<CompleteMultipartUploadResult><ETag>&quot;" + final_etag +
                  "&quot;</ETag></CompleteMultipartUploadResult>";
      return 0;
    }

    // Multipart: DELETE /<bucket>/<key>?uploadId=UID (Abort)
    if (!bucket_only && req.method == HttpMethod::kDelete &&
        qmap.count("uploadId")) {
      uploads_.erase(qmap["uploadId"]);
      resp.status = 204;
      return 0;
    }

    // PUT /<bucket>/<key> (CopyObject or PutObject)
    if (!bucket_only && req.method == HttpMethod::kPut) {
      std::string copy_src = find_hdr("x-amz-copy-source");
      if (!copy_src.empty()) {
        std::string dec = s3_url_decode(copy_src, false);
        std::string exp_pfx = "/" + bucket_ + "/";
        if (dec.compare(0, exp_pfx.size(), exp_pfx) != 0) {
          resp.status = 404;
          resp.body = "<Error><Code>NoSuchKey</Code></Error>";
          return 0;
        }
        std::string src_key = dec.substr(exp_pfx.size());
        auto sit = objects_.find(src_key);
        if (sit == objects_.end()) {
          resp.status = 404;
          resp.body = "<Error><Code>NoSuchKey</Code></Error>";
          return 0;
        }
        StoredObject dst = sit->second;
        if (ascii_equals_ignore_case(find_hdr("x-amz-metadata-directive"),
                                     "REPLACE")) {
          dst.user_meta.clear();
          for (const auto &h : req.headers) {
            std::string ln = to_lower_ascii(h.name);
            if (ln.compare(0, 11, "x-amz-meta-") == 0) {
              dst.user_meta[ln] = h.value;
            }
          }
        }
        objects_[key] = dst;
        resp.status = 200;
        resp.body = "<CopyObjectResult><ETag>&quot;" + dst.etag +
                    "&quot;</ETag><LastModified>" + dst.last_modified_iso +
                    "</LastModified></CopyObjectResult>";
        return 0;
      }

      StoredObject obj;
      obj.body = body;
      MemoryUploadSource msrc(body);
      compute_md5_hex(&msrc, 0, body.size(), &obj.etag);
      for (const auto &h : req.headers) {
        std::string ln = to_lower_ascii(h.name);
        if (ln.compare(0, 11, "x-amz-meta-") == 0) {
          obj.user_meta[ln] = h.value;
        }
      }
      objects_[key] = obj;
      resp.status = 200;
      resp.headers.push_back({"ETag", "\"" + obj.etag + "\""});
      return 0;
    }

    // HEAD /<bucket>/<key>
    if (!bucket_only && req.method == HttpMethod::kHead) {
      auto it = objects_.find(key);
      if (it == objects_.end()) {
        resp.status = 404;
        return 0;
      }
      std::string inm = find_hdr("If-None-Match");
      if (!inm.empty() && inm == "\"" + it->second.etag + "\"") {
        resp.status = 304;
        return 0;
      }
      resp.status = 200;
      resp.headers.push_back(
          {"Content-Length", std::to_string(it->second.body.size())});
      resp.headers.push_back({"ETag", "\"" + it->second.etag + "\""});
      resp.headers.push_back({"Last-Modified", it->second.last_modified_http});
      for (const auto &mkv : it->second.user_meta) {
        resp.headers.push_back({mkv.first, mkv.second});
      }
      return 0;
    }

    // GET /<bucket>/<key>
    if (!bucket_only && req.method == HttpMethod::kGet) {
      auto it = objects_.find(key);
      if (it == objects_.end()) {
        resp.status = 404;
        resp.body = "<Error><Code>NoSuchKey</Code></Error>";
        return 0;
      }
      const std::string &data = it->second.body;
      uint64_t start = 0;
      uint64_t end = data.empty() ? 0 : data.size() - 1;
      bool is_range = false;
      std::string rh = find_hdr("Range");
      if (rh.compare(0, 6, "bytes=") == 0) {
        is_range = true;
        size_t dash = rh.find('-', 6);
        start = std::stoull(rh.substr(6, dash - 6));
        end = std::stoull(rh.substr(dash + 1));
        if (start >= data.size()) {
          resp.status = 416;
          return 0;
        }
        if (end >= data.size()) end = data.size() - 1;
      }
      size_t len = data.empty() ? 0 : static_cast<size_t>(end - start + 1);
      resp.status = is_range ? 206 : 200;
      resp.headers.push_back({"Content-Length", std::to_string(len)});
      resp.headers.push_back({"ETag", "\"" + it->second.etag + "\""});
      if (is_range) {
        resp.headers.push_back(
            {"Content-Range", "bytes " + std::to_string(start) + "-" +
                                  std::to_string(end) + "/" +
                                  std::to_string(data.size())});
      }
      if (req.sink) {
        req.sink->reset();
        if (len > 0) {
          ssize_t w = req.sink->write(data.data() + start, len);
          if (w != static_cast<ssize_t>(len)) return -EIO;
        }
        resp.sink_bytes = len;
      } else if (len > 0) {
        resp.body.assign(data.data() + start, len);
      }
      return 0;
    }

    // DELETE /<bucket>/<key>
    if (!bucket_only && req.method == HttpMethod::kDelete) {
      objects_.erase(key);
      resp.status = 204;
      return 0;
    }

    resp.status = 405;
    return 0;
  }

 private:
  std::string bucket_;
  std::string access_key_;
  std::string secret_key_;
  std::string region_;
  mutable std::mutex mu_;
  std::map<std::string, StoredObject> objects_;
  std::unordered_map<std::string, MultipartSession> uploads_;
  std::map<std::string, int> fail_hosts_;
  std::map<std::string, int> host_counts_;
  int fail_part_number_ = 0;
  uint64_t next_upload_id_ = 0;
};

CloudDriveConfig make_test_s3_config(
    std::string endpoint = "http://rustfs-1:9000",
    std::string bucket = "test-bucket", std::string prefix = "") {
  CloudDriveConfig cfg;
  cfg.provider = Provider::kS3;
  cfg.s3_endpoint = std::move(endpoint);
  cfg.s3_bucket = std::move(bucket);
  cfg.s3_prefix = std::move(prefix);
  cfg.s3_region = "us-east-1";
  cfg.s3_access_key = "s3testadmin";
  cfg.s3_secret_key = "RustFS@Cluster2026!";
  std::string err;
  int r = cfg.finalize(&err);
  EXPECT_EQ(r, 0) << err;
  return cfg;
}

TEST(S3ProviderTest, SigV4OfficialGoldenVector) {
  // AWS S3 official SigV4 documentation example: GET Bucket (List Objects)
  S3SigV4Input in;
  in.method = "GET";
  in.host_hdr = "examplebucket.s3.amazonaws.com";
  in.canonical_uri = "/";
  in.query_params = {{"prefix", "J"}, {"max-keys", "2"}};  // intentionally unsorted
  in.access_key = "AKIAIOSFODNN7EXAMPLE";
  in.secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
  in.region = "us-east-1";
  in.service = "s3";
  in.amz_date = "20130524T000000Z";

  S3SigV4Output out;
  ASSERT_TRUE(s3_sign_v4(in, &out));
  EXPECT_EQ(out.canonical_query, "max-keys=2&prefix=J");
  EXPECT_EQ(out.signed_headers, "host;x-amz-content-sha256;x-amz-date");
  EXPECT_EQ(out.signature,
            "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7");
  EXPECT_EQ(out.authorization,
            "AWS4-HMAC-SHA256 "
            "Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
            "SignedHeaders=host;x-amz-content-sha256;x-amz-date, "
            "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7");

  // Cached signing key must produce the exact same signature.
  uint8_t ksigning[32];
  ASSERT_TRUE(s3_derive_signing_key(in.secret_key, "20130524", "us-east-1",
                                    "s3", ksigning));
  S3SigV4Output out_cached;
  ASSERT_TRUE(s3_sign_v4(in, &out_cached, ksigning));
  EXPECT_EQ(out_cached.signature, out.signature);
}

TEST(S3ProviderTest, ParseEndpointsAndConfigRoundTrip) {
  EXPECT_EQ(parse_provider("s3"), Provider::kS3);
  EXPECT_EQ(parse_provider("RustFS"), Provider::kS3);
  EXPECT_EQ(parse_provider("minio"), Provider::kS3);
  EXPECT_EQ(parse_provider("s3-compatible"), Provider::kS3);
  EXPECT_STREQ(provider_name(Provider::kS3), "s3");

  auto eps = parse_s3_endpoints(
      "http://rustfs-1:9000/, http://rustfs-2:80, https://s3.example.com:443, "
      "http://[::1]:9000");
  ASSERT_EQ(eps.size(), 4u);
  EXPECT_EQ(eps[0].host_hdr, "rustfs-1:9000");
  EXPECT_EQ(eps[0].base_url, "http://rustfs-1:9000");
  EXPECT_EQ(eps[1].host_hdr, "rustfs-2");
  EXPECT_EQ(eps[1].base_url, "http://rustfs-2");
  EXPECT_EQ(eps[2].host_hdr, "s3.example.com");
  EXPECT_EQ(eps[2].base_url, "https://s3.example.com");
  EXPECT_EQ(eps[3].host_hdr, "[::1]:9000");
  EXPECT_EQ(eps[3].base_url, "http://[::1]:9000");

  // Config parse + JSON roundtrip without OAuth fields.
  const std::string json = R"({
    "provider": "rustfs",
    "s3_endpoint": "http://rustfs-1:9000/, http://rustfs-2:9000",
    "s3_bucket": "/my-bucket/",
    "s3_prefix": "/team/data/",
    "s3_region": "cn-north-1",
    "s3_access_key": "ak123",
    "s3_secret_key": "sk456",
    "network_profile": "intranet",
    "persist_meta_cache": true
  })";
  CloudDriveConfig cfg;
  std::string err;
  ASSERT_EQ(parse_cloud_drive_config(json, &cfg, &err), 0) << err;
  EXPECT_EQ(cfg.provider, Provider::kS3);
  EXPECT_EQ(cfg.s3_endpoint, "http://rustfs-1:9000,http://rustfs-2:9000");
  EXPECT_EQ(cfg.api_base_url, "http://rustfs-1:9000");
  EXPECT_EQ(cfg.s3_bucket, "my-bucket");
  EXPECT_EQ(cfg.s3_prefix, "team/data");
  EXPECT_EQ(cfg.s3_region, "cn-north-1");
  EXPECT_EQ(cfg.upload_cutoff, 64ULL * 1024 * 1024);
  EXPECT_EQ(cfg.upload_chunk_size, 16ULL * 1024 * 1024);

  CloudDriveConfig rt;
  ASSERT_EQ(parse_cloud_drive_config(cfg.to_json(), &rt, &err), 0) << err;
  EXPECT_EQ(rt.s3_endpoint, cfg.s3_endpoint);
  EXPECT_EQ(rt.s3_bucket, cfg.s3_bucket);
  EXPECT_EQ(rt.s3_prefix, cfg.s3_prefix);
  EXPECT_EQ(rt.s3_access_key, cfg.s3_access_key);
  EXPECT_EQ(rt.s3_secret_key, cfg.s3_secret_key);

  // Scope isolation across buckets, prefixes, and crypt modes.
  CloudDriveConfig cfg2 = cfg;
  cfg2.s3_prefix = "other/prefix";
  auto s1 = make_cloud_drive_shared(cfg);
  auto s2 = make_cloud_drive_shared(cfg2);
  EXPECT_NE(s1->meta_cache_scope, s2->meta_cache_scope);
  EXPECT_NE(derive_read_cache_account_scope(cfg),
            derive_read_cache_account_scope(cfg2));
  EXPECT_NE(derive_journal_dir(cfg, "/tmp/ossfs-j"),
            derive_journal_dir(cfg2, "/tmp/ossfs-j"));

  // Validation rejects missing bucket / secret key.
  CloudDriveConfig bad;
  ASSERT_LT(parse_cloud_drive_config(
                R"({"provider":"s3","s3_endpoint":"http://127.0.0.1:9000","s3_access_key":"ak","s3_secret_key":"sk"})",
                &bad, &err),
            0);
  ASSERT_LT(parse_cloud_drive_config(
                R"({"provider":"s3","s3_endpoint":"http://127.0.0.1:9000","s3_bucket":"b","s3_access_key":"ak"})",
                &bad, &err),
            0);
}

TEST(S3ProviderTest, ListV2XmlAndDateParsing) {
  const std::string xml = R"(<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>bkt</Name>
  <EncodingType>url</EncodingType>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>tok%2B1&amp;2</NextContinuationToken>
  <Contents>
    <Key>dir/hello+world%2B1.txt</Key>
    <LastModified>2026-12-18T08:15:30.000Z</LastModified>
    <ETag>&quot;d41d8cd98f00b204e9800998ecf8427e&quot;</ETag>
    <Size>42</Size>
  </Contents>
  <CommonPrefixes>
    <Prefix>dir/sub+folder/</Prefix>
  </CommonPrefixes>
</ListBucketResult>)";

  S3ListV2Result res;
  ASSERT_TRUE(s3_parse_list_v2_xml(xml, &res));
  EXPECT_TRUE(res.is_truncated);
  EXPECT_EQ(res.next_continuation_token, "tok%2B1&2");
  ASSERT_EQ(res.objects.size(), 1u);
  EXPECT_EQ(res.objects[0].key, "dir/hello world+1.txt");
  EXPECT_EQ(res.objects[0].size, 42u);
  EXPECT_EQ(res.objects[0].etag, "d41d8cd98f00b204e9800998ecf8427e");
  EXPECT_GT(res.objects[0].mtime.tv_sec, 1700000000);
  ASSERT_EQ(res.common_prefixes.size(), 1u);
  EXPECT_EQ(res.common_prefixes[0], "dir/sub folder/");

  struct timespec ts {};
  ASSERT_TRUE(s3_parse_http_date("Fri, 18 Dec 2026 08:15:30 GMT", &ts));
  EXPECT_EQ(ts.tv_sec, res.objects[0].mtime.tv_sec);

  std::vector<S3DeleteError> del_errs;
  s3_parse_delete_errors_xml(
      "<DeleteResult><Error><Key>a</Key><Code>AccessDenied</Code>"
      "<Message>denied</Message></Error></DeleteResult>",
      &del_errs);
  ASSERT_EQ(del_errs.size(), 1u);
  EXPECT_EQ(del_errs[0].key, "a");
  EXPECT_EQ(del_errs[0].code, "AccessDenied");
}

TEST(S3ProviderTest, CrudMultipartStreamingCopyRenameAndBatchDelete) {
  CloudDriveConfig cfg = make_test_s3_config(
      "http://rustfs-1:9000", "test-bucket", "mount-prefix");
  cfg.upload_cutoff = 128 * 1024;  // Force multipart above 128 KiB.
  auto mock = std::make_unique<MockS3Transport>(
      cfg.s3_bucket, cfg.s3_access_key, cfg.s3_secret_key, cfg.s3_region);
  auto *mock_raw = mock.get();
  auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
  auto api = new_s3_api(cfg, tokens, std::move(mock));
  set_s3_min_part_size_for_test(api.get(), 64 * 1024);

  // 1. Root & Quota
  DriveItem root;
  ASSERT_EQ(api->get_root(&root), 0);
  EXPECT_EQ(root.id, "/");
  EXPECT_TRUE(root.is_dir);
  DriveQuota quota;
  ASSERT_EQ(api->get_quota(&quota), 0);
  EXPECT_GT(quota.total_bytes, 0u);

  // 2. Folder creation + single-shot PUT + Range GET + 304 revalidate
  DriveItem dir;
  ASSERT_EQ(api->create_folder("/", "docs", &dir), 0);
  EXPECT_EQ(dir.id, "/docs");
  EXPECT_TRUE(dir.is_dir);

  const std::string payload = "Hello native C++ S3 SigV4 RustFS backend!";
  MemoryUploadSource src(payload);
  DriveItem file;
  ASSERT_EQ(api->upload_new("/docs", "hello.txt", &src, &file), 0);
  EXPECT_EQ(file.id, "/docs/hello.txt");
  EXPECT_EQ(file.size, payload.size());
  EXPECT_TRUE(is_hex_md5(file.content_hash));

  // Verify direct single-RTT path resolution.
  DriveItem resolved;
  ASSERT_EQ(api->resolve_path_direct(root, "/docs/hello.txt", &resolved), 0);
  EXPECT_EQ(resolved.id, "/docs/hello.txt");
  EXPECT_EQ(resolved.size, payload.size());

  // Verify conditional If-None-Match 304 revalidation.
  DriveItem reval;
  ASSERT_EQ(api->revalidate_item(file, &reval), 0);
  EXPECT_EQ(reval.version, file.version);

  // Verify partial Range download.
  StringResponseSink sink;
  ASSERT_EQ(api->download(file, 6, 10, &sink), 10);
  EXPECT_EQ(sink.data(), payload.substr(6, 10));

  // 3. set_mtime persists via x-amz-meta-mtime.
  DriveItem mt_out;
  ASSERT_EQ(api->set_mtime(file, timespec{1760000123, 0}, &mt_out), 0);
  DriveItem fetched;
  ASSERT_EQ(api->get_item("/docs/hello.txt", &fetched), 0);
  EXPECT_EQ(fetched.mtime.tv_sec, 1760000123);

  // 4. Multipart Upload (> 128 KiB -> 4 x 64 KiB parts = 200 KiB).
  std::string big_data(200 * 1024, '\0');
  for (size_t i = 0; i < big_data.size(); i++) {
    big_data[i] = static_cast<char>((i * 31 + 7) & 0xFF);
  }
  MemoryUploadSource big_src(big_data);
  DriveItem big_item;
  ASSERT_EQ(api->upload_new("/docs", "big.bin", &big_src, &big_item), 0);
  EXPECT_EQ(big_item.size, big_data.size());
  EXPECT_EQ(mock_raw->active_multipart_count(), 0u);

  StringResponseSink big_sink;
  ASSERT_EQ(api->download(big_item, 0, big_data.size(), &big_sink),
            static_cast<ssize_t>(big_data.size()));
  EXPECT_EQ(big_sink.data(), big_data);

  // Multipart failure aborts session cleanly without leaking UploadId.
  mock_raw->set_fail_part_number(2);
  DriveItem fail_item;
  EXPECT_LT(api->upload_new("/docs", "abort_me.bin", &big_src, &fail_item), 0);
  EXPECT_EQ(mock_raw->active_multipart_count(), 0u);
  mock_raw->set_fail_part_number(0);

  // 5. Streaming Upload (both single-shot fast path and multi-part path).
  {
    std::unique_ptr<StreamingUploadHandle> sh;
    ASSERT_EQ(api->begin_streaming_upload("/docs", "stream_small.bin", nullptr,
                                          0, 64 * 1024, &sh),
              0);
    DriveItem s_out;
    ASSERT_EQ(sh->write_chunk("tiny-stream", 11, true, &s_out), 0);
    EXPECT_EQ(s_out.size, 11u);
  }
  {
    std::unique_ptr<StreamingUploadHandle> sh;
    ASSERT_EQ(api->begin_streaming_upload("/docs", "stream_multi.bin", nullptr,
                                          0, 64 * 1024, &sh),
              0);
    std::string chunk1(70 * 1024, 'A');
    std::string chunk2(70 * 1024, 'B');
    std::string chunk3(10 * 1024, 'C');
    DriveItem s_out;
    ASSERT_EQ(sh->write_chunk(chunk1.data(), chunk1.size(), false, nullptr), 0);
    ASSERT_EQ(sh->write_chunk(chunk2.data(), chunk2.size(), false, nullptr), 0);
    ASSERT_EQ(sh->write_chunk(chunk3.data(), chunk3.size(), true, &s_out), 0);
    EXPECT_EQ(s_out.size, chunk1.size() + chunk2.size() + chunk3.size());
    StringResponseSink s_sink;
    ASSERT_EQ(api->download(s_out, 0, s_out.size, &s_sink),
              static_cast<ssize_t>(s_out.size));
    EXPECT_EQ(s_sink.data(), chunk1 + chunk2 + chunk3);
  }

  // 6. Paginated list_children (page_size=2).
  std::vector<DriveItem> listed;
  std::string page_tok;
  int pages = 0;
  do {
    ASSERT_EQ(api->list_children("/docs", &listed, &page_tok, 2), 0);
    pages++;
  } while (!page_tok.empty());
  EXPECT_GE(pages, 2);
  EXPECT_EQ(listed.size(), 4u);

  // 7. File copy, file move, directory move, and batch delete.
  DriveItem copied;
  ASSERT_EQ(api->copy(file, "/docs", "hello_copy.txt", &copied), 0);
  EXPECT_EQ(copied.id, "/docs/hello_copy.txt");

  DriveItem moved_dir;
  ASSERT_EQ(api->move(dir, "/", "docs_renamed", &moved_dir), 0);
  EXPECT_EQ(moved_dir.id, "/docs_renamed");
  DriveItem after_move;
  EXPECT_EQ(api->get_item("/docs/hello.txt", &after_move), -ENOENT);
  ASSERT_EQ(api->get_item("/docs_renamed/hello.txt", &after_move), 0);
  EXPECT_EQ(after_move.size, payload.size());

  // Batch delete.
  std::vector<DriveItem> del_list;
  page_tok.clear();
  ASSERT_EQ(api->list_children("/docs_renamed", &del_list, &page_tok, 100), 0);
  ASSERT_GE(del_list.size(), 4u);
  ASSERT_EQ(api->remove_batch(del_list), 0);
  EXPECT_EQ(api->get_item("/docs_renamed/hello.txt", &after_move), -ENOENT);
}

TEST(S3ProviderTest, MultiEndpointRoundRobinAndAutomaticFailover) {
  CloudDriveConfig cfg = make_test_s3_config(
      "http://rustfs-1:9000,http://rustfs-2:9000,http://rustfs-3:9000",
      "rr-bucket");
  auto mock = std::make_unique<MockS3Transport>(
      cfg.s3_bucket, cfg.s3_access_key, cfg.s3_secret_key, cfg.s3_region);
  auto *mock_raw = mock.get();
  auto shared_prov = std::make_shared<CloudProviderShared>();
  auto tokens = std::make_shared<OAuthTokenManager>(cfg, "");
  auto api = new_s3_api(cfg, tokens, std::move(mock), shared_prov);

  // 6 requests should spread evenly across all 3 endpoints (2 each).
  for (int i = 0; i < 6; i++) {
    DriveItem root;
    ASSERT_EQ(api->get_root(&root), 0);
  }
  auto counts = mock_raw->host_request_counts();
  EXPECT_EQ(counts["rustfs-1:9000"], 2);
  EXPECT_EQ(counts["rustfs-2:9000"], 2);
  EXPECT_EQ(counts["rustfs-3:9000"], 2);

  // Inject hard connection error on rustfs-1 and HTTP 503 on rustfs-2 ->
  // requests must fail over cleanly to rustfs-3 and re-sign with its Host!
  mock_raw->set_fail_host("rustfs-1:9000", -ECONNREFUSED);
  mock_raw->set_fail_host("rustfs-2:9000", 503);
  MemoryUploadSource src("failover-payload");
  DriveItem item;
  ASSERT_EQ(api->upload_new("/", "survive.txt", &src, &item), 0);
  StringResponseSink sink;
  ASSERT_EQ(api->download(item, 0, item.size, &sink),
            static_cast<ssize_t>(item.size));
  EXPECT_EQ(sink.data(), "failover-payload");
}

TEST(S3ProviderTest, CloudDriveStoreWithCryptV2OverS3) {
  CloudDriveConfig cfg = make_test_s3_config("http://rustfs-1:9000", "enc-bkt");
  cfg.crypt_password = "super-secret-rustfs-pass";
  cfg.crypt_salt = "rustfs-salt-2026";
  cfg.crypt_format = "v2";
  cfg.crypt_filename_encryption = "standard";

  auto shared = make_cloud_drive_shared(cfg);
  ASSERT_TRUE(shared->crypt && shared->crypt->valid());

  auto mock = std::make_unique<MockS3Transport>(
      cfg.s3_bucket, cfg.s3_access_key, cfg.s3_secret_key, cfg.s3_region);
  auto *mock_raw = mock.get();
  auto raw_api =
      new_s3_api(cfg, shared->tokens, std::move(mock), shared->provider_shared);
  auto crypt_api = new_crypt_cloud_drive_api(std::move(raw_api), shared->crypt);

  ObjStoreOptions opts;
  opts.cloud_drive_shared = shared;
  CloudDriveStore store(shared, std::move(crypt_api), opts);

  const std::string plain = "Confidential 100GbE RustFS AEAD-GCM v2 payload!";
  struct iovec wiov {
    const_cast<char *>(plain.data()), plain.size()
  };
  ASSERT_EQ(store.put_object("/secret.txt", &wiov, 1),
            static_cast<ssize_t>(plain.size()));

  // Verify raw S3 object has encrypted name ("en2.*") and OSSCDEN2 magic!
  auto raw_objs = mock_raw->snapshot_objects();
  ASSERT_EQ(raw_objs.size(), 1u);
  const auto &kv = *raw_objs.begin();
  EXPECT_EQ(kv.first.rfind("en2.", 0), 0u) << "key=" << kv.first;
  ASSERT_GE(kv.second.body.size(), 8u);
  EXPECT_EQ(kv.second.body.substr(0, 8), "OSSCDEN2");

  // Verify plaintext reads back identically through CloudDriveStore.
  std::string read_back(plain.size(), '\0');
  struct iovec riov {
    &read_back[0], read_back.size()
  };
  ASSERT_EQ(store.get_object_range("/secret.txt", &riov, 1, 0),
            static_cast<ssize_t>(plain.size()));
  EXPECT_EQ(read_back, plain);
}

}  // namespace
}  // namespace clouddrive
}  // namespace OssFileSystem

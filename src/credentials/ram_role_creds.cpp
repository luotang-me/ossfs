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

#include "ram_role_creds.h"

#include <openssl/crypto.h>
#include <photon/common/estring.h>
#include <photon/net/http/client.h>
#include <photon/thread/thread.h>

#include <sstream>

#include "common/diagnostic_log.h"
#include "common/logger.h"
#include "common/macros.h"
#include "common/utils.h"

namespace OssFileSystem {

using Verb = photon::net::http::Verb;

std::string_view kECSMetadataTokenUrl =
    "http://100.100.100.200/latest/api/token";
std::string_view kECSMetadataTokenHeaderTTL =
    "X-aliyun-ecs-metadata-token-ttl-seconds";
std::string_view kECSMetadataTokenHeader = "X-aliyun-ecs-metadata-token";
std::string_view kECSMetadataTokenDefaultTTL = "180";
std::string_view kRamUrlBase =
    "http://100.100.100.200/latest/meta-data/ram/security-credentials/";

namespace {

constexpr size_t kMaxEcsTokenBytes = 64ULL * 1024;
constexpr size_t kMaxEcsMetaBytes = 1024ULL * 1024;

// M12: Bounded streaming read handles both Content-Length and chunked transfer
// encoding while preventing an oversized/malicious metadata response from OOMing
// the daemon.
int read_http_resp_bounded(photon::net::http::Response &http_resp,
                           std::string &out, size_t max_bytes) {
  out.clear();
  const auto cl = http_resp.headers.content_length();
  if (cl > 0 && static_cast<size_t>(cl) > max_bytes) {
    return -EFBIG;
  }
  if (cl > 0) {
    out.reserve(static_cast<size_t>(cl));
  }
  char buf[4096];
  while (true) {
    ssize_t n = http_resp.read(buf, sizeof(buf));
    if (n < 0) return -EIO;
    if (n == 0) break;
    if (out.size() + static_cast<size_t>(n) > max_bytes) {
      out.clear();
      return -EFBIG;
    }
    out.append(buf, static_cast<size_t>(n));
  }
  if (cl > 0 && out.size() != static_cast<size_t>(cl)) {
    return -EIO;
  }
  return 0;
}

}  // namespace

int RamRoleCredentialsProvider::get_ecs_meta(std::string_view url,
                                             std::string &resp) {
  RELEASE_ASSERT(photon::CURRENT);

  auto client = photon::net::http::new_http_client();
  DEFER(delete client);

  client->timeout(10000000);  // 10s

  std::string token;

  // Get ECS metadata token.
  {
    auto op = client->new_operation(Verb::PUT, kECSMetadataTokenUrl, 65528);
    DEFER(op->destroy());

    op->req.headers.insert(kECSMetadataTokenHeaderTTL,
                           kECSMetadataTokenDefaultTTL);

    if (op->call() != 0) {
      int saved_errno = errno;
      LOG_ERROR("failed to get ecs metadata token: `, error: `",
                kECSMetadataTokenUrl, saved_errno);
      return -saved_errno;
    }

    if (op->status_code == 200) {
      int rr = read_http_resp_bounded(op->resp, token, kMaxEcsTokenBytes);
      if (rr != 0) {
        LOG_ERROR("failed to read ecs metadata token: `, err: `",
                  kECSMetadataTokenUrl, rr);
        return rr;
      }
    } else {
      LOG_WARN("failed to get ecs metadata token: `, error: `",
               kECSMetadataTokenUrl, op->status_code);
    }
  }

  // Get ECS metadata.
  {
    auto op = client->new_operation(Verb::GET, url, 65528);
    DEFER(op->destroy());

    if (!token.empty()) {
      op->req.headers.insert(kECSMetadataTokenHeader, token);
    }

    if (op->call() != 0) {
      int saved_errno = errno;
      LOG_ERROR("failed to get ecs metadata: `, error: `", url, saved_errno);
      return -saved_errno;
    }

    if (op->status_code != 200) {
      LOG_ERROR("failed to get ecs metadata: `, status: `", url,
                op->status_code);
      if (op->status_code == 429 || op->status_code == 503) {
        // Only the delta-seconds form of Retry-After is supported.
        uint64_t retry_after_sec =
            estring_view(op->resp.headers.get_value("Retry-After")).to_uint64();
        if (retry_after_sec > 0) {
          set_retry_after(retry_after_sec);
        }
      }
      return -EIO;
    }

    int rr = read_http_resp_bounded(op->resp, resp, kMaxEcsMetaBytes);
    if (rr != 0) {
      LOG_ERROR("failed to read ecs metadata: `, err: `", url, rr);
      return rr;
    }
  }

  return 0;
}

RamRoleCredentialsProvider::RamRoleCredentialsProvider(
    std::string_view ram_role, bool backoff_enabled)
    : CredentialsProvider(backoff_enabled) {
  estring_view esv(ram_role);
  if (esv.starts_with("http://")) {
    url_ = std::string(ram_role);
  } else {
    url_ = kRamUrlBase + std::string(ram_role);
  }
}

int RamRoleCredentialsProvider::get_credentials(ObjCredentials &out_creds,
                                                time_t &expiration) {
  std::string response;
  DEFER({
    if (!response.empty()) {
      OPENSSL_cleanse(&response[0], response.size());
      response.clear();
    }
  });
  int r = get_ecs_meta(url_, response);
  if (r != 0) {
    return r;
  }

  RamCredMap creds_map;
  DEFER({
    for (auto &kv : creds_map) {
      if (!kv.second.empty()) {
        OPENSSL_cleanse(&kv.second[0], kv.second.size());
      }
    }
  });
  r = CredentialsParser::from_json(response, creds_map);
  if (r != 0) {
    LOG_ERROR("failed to parse ram role: `, error: `",
              diagnostic_log::sanitize(url_, 256), r);
    return r;
  }

  LOG_INFO("Success to get ram role creds, expiration: `",
           creds_map[CredentialsParser::kExpiration]);

  out_creds = {creds_map[CredentialsParser::kAccessKeyId],
               creds_map[CredentialsParser::kAccessKeySecret],
               creds_map[CredentialsParser::kSecurityToken]};
  expiration = CredentialsParser::expiration_to_time(
      creds_map[CredentialsParser::kExpiration]);
  return 0;
}

};  // namespace OssFileSystem

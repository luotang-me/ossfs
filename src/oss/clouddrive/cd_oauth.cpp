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

#include "cd_oauth.h"
#include "cd_http.h"
#include "credentials/creds_provider.h"
#include "cd_rdma_http.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <unordered_set>
#include <vector>

#include "cd_json.h"
#include "common/logger.h"
#include "common/s3_sse.h"

namespace OssFileSystem {
namespace clouddrive {

namespace {

constexpr const char kGoogleTokenUrl[] = "https://oauth2.googleapis.com/token";
constexpr const char kGcpMetadataTokenUrl[] =
    "http://metadata.google.internal/computeMetadata/v1/instance/"
    "service-accounts/default/token";
constexpr const char kGoogleApiBase[] = "https://www.googleapis.com/drive/v3";
constexpr const char kGoogleUploadBase[] =
    "https://www.googleapis.com/upload/drive/v3";
constexpr const char kGoogleDefaultScope[] =
    "https://www.googleapis.com/auth/drive";

constexpr const char kOneDriveDefaultScope[] =
    "Files.ReadWrite.All offline_access";

constexpr const char kBaiduTokenUrl[] =
    "https://openapi.baidu.com/oauth/2.0/token";
constexpr const char kBaiduApiBase[] = "https://pan.baidu.com";
constexpr const char kBaiduUploadBase[] = "https://d.pcs.baidu.com";
constexpr uint64_t kBaiduDefaultSlice = 4ULL * 1024 * 1024;

// OneDrive requires multiples of 320 KiB and supports up to 250 MiB simple PUT
// and session fragments on modern Graph endpoints.
constexpr uint64_t kOneDriveChunkAlign = 320 * 1024;
constexpr uint64_t kOneDriveMaxChunk = 250ULL * 1024 * 1024;
constexpr uint64_t kOneDriveMaxSimpleUpload = 250ULL * 1024 * 1024;
// Google Drive requires multiples of 256 KiB and benefits from larger chunks
// (up to 256 MiB) on high-bandwidth links.
constexpr uint64_t kGoogleChunkAlign = 256 * 1024;
constexpr uint64_t kGoogleMaxChunk = 256ULL * 1024 * 1024;
// S3 / RustFS multipart upload constraints (AWS S3 spec: 5 MiB min non-final
// part, 5 GiB max single-shot PUT).
constexpr uint64_t kS3MinMultipartPartSize = 5ULL * 1024 * 1024;
constexpr uint64_t kS3DefaultMultipartPartSize = 16ULL * 1024 * 1024;
constexpr uint64_t kS3MaxMultipartPartSize = 512ULL * 1024 * 1024;
constexpr uint64_t kS3DefaultUploadCutoff = 64ULL * 1024 * 1024;
constexpr uint64_t kS3MaxSinglePutSize = 5ULL * 1024 * 1024 * 1024;

constexpr size_t kMaxConfigSize = 1024 * 1024;

std::string strip_trailing_slash(std::string s) {
  while (!s.empty() && s.back() == '/') s.pop_back();
  return s;
}

std::string strip_leading_slash(std::string s) {
  while (!s.empty() && s.front() == '/') s.erase(s.begin());
  return s;
}

bool url_has_path(std::string_view url) {
  auto scheme = url.find("://");
  size_t host_start = (scheme == std::string_view::npos) ? 0 : scheme + 3;
  auto slash = url.find('/', host_start);
  return slash != std::string_view::npos && slash + 1 < url.size();
}

bool read_small_file(const std::string &path, std::string *text,
                     std::string *error) {
  // P24 (P1-10): Use CredentialsParser::read_file_safe() (O_NONBLOCK + S_ISREG
  // + bounded size) so FIFOs/pipes/devices never block config/token loads.
  std::string err;
  int r = CredentialsParser::read_file_safe(path, text, &err, kMaxConfigSize);
  if (r < 0) {
    if (error) *error = err.empty() ? ("cannot read " + path) : err;
    return false;
  }
  return true;
}

bool parse_service_account_json(std::string_view body,
                                std::string_view source_label,
                                std::string *email, std::string *private_key,
                                std::string *key_id, std::string *token_uri,
                                std::string *error) {
  auto doc = parse_json(body);
  if (!doc) {
    if (error) {
      *error = std::string(source_label) + " is not valid JSON";
    }
    return false;
  }
  std::string em = json_str(doc["client_email"]);
  std::string pk = json_str(doc["private_key"]);
  if (em.empty() || pk.empty()) {
    if (error) {
      *error = std::string(source_label) +
               " must contain \"client_email\" and \"private_key\"";
    }
    return false;
  }
  if (email) *email = std::move(em);
  if (private_key) *private_key = std::move(pk);
  if (key_id) *key_id = json_str(doc["private_key_id"]);
  if (token_uri) *token_uri = json_str(doc["token_uri"]);
  return true;
}

bool load_service_account_fields(const std::string &path, std::string *email,
                                 std::string *private_key, std::string *key_id,
                                 std::string *token_uri, std::string *error) {
  std::string body;
  if (!read_small_file(path, &body, error)) return false;
  return parse_service_account_json(
      body, "service_account_file (" + path + ")", email, private_key, key_id,
      token_uri, error);
}

bool list_service_account_dir_files(const std::string &dir,
                                    std::vector<std::string> *paths,
                                    std::string *error) {
  DIR *dp = ::opendir(dir.c_str());
  if (!dp) {
    if (error) {
      *error = "cannot open service_account_dir " + dir + ": " +
               std::string(strerror(errno));
    }
    return false;
  }
  paths->clear();
  while (struct dirent *de = ::readdir(dp)) {
    std::string name(de->d_name);
    if (name.size() > 5 && name.compare(name.size() - 5, 5, ".json") == 0) {
      paths->push_back(dir + "/" + name);
    }
  }
  ::closedir(dp);
  std::sort(paths->begin(), paths->end());
  if (paths->empty()) {
    if (error) {
      *error = "service_account_dir " + dir + " contains no *.json files";
    }
    return false;
  }
  return true;
}

bool sign_rs256_jwt(const std::string &header_json,
                    const std::string &claims_json,
                    const std::string &private_key_pem,
                    std::string *assertion_out) {
  std::string signing_input =
      base64url_encode(reinterpret_cast<const uint8_t *>(header_json.data()),
                       header_json.size()) +
      "." +
      base64url_encode(reinterpret_cast<const uint8_t *>(claims_json.data()),
                       claims_json.size());

  BIO *bio = BIO_new_mem_buf(private_key_pem.data(),
                             static_cast<int>(private_key_pem.size()));
  if (!bio) return false;
  EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (!pkey) return false;

  EVP_MD_CTX *md = EVP_MD_CTX_new();
  if (!md) {
    EVP_PKEY_free(pkey);
    return false;
  }
  size_t sig_len = 0;
  bool ok =
      EVP_DigestSignInit(md, nullptr, EVP_sha256(), nullptr, pkey) == 1 &&
      EVP_DigestSignUpdate(md, signing_input.data(), signing_input.size()) ==
          1 &&
      EVP_DigestSignFinal(md, nullptr, &sig_len) == 1 && sig_len > 0;
  std::vector<uint8_t> sig(ok ? sig_len : 0);
  if (ok) {
    ok = EVP_DigestSignFinal(md, sig.data(), &sig_len) == 1;
    if (ok) sig.resize(sig_len);
  }
  EVP_MD_CTX_free(md);
  EVP_PKEY_free(pkey);
  if (!ok) return false;

  *assertion_out = signing_input + "." + base64url_encode(sig.data(), sig.size());
  return true;
}

bool compute_x509_thumbprints(const std::string &cert_pem,
                              std::string *x5t_b64url,
                              std::string *x5t_s256_b64url) {
  BIO *bio = BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()));
  if (!bio) return false;
  X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (!cert) return false;

  unsigned char sha1_buf[EVP_MAX_MD_SIZE];
  unsigned int sha1_len = 0;
  unsigned char sha256_buf[EVP_MAX_MD_SIZE];
  unsigned int sha256_len = 0;
  bool ok = (X509_digest(cert, EVP_sha1(), sha1_buf, &sha1_len) == 1 &&
             X509_digest(cert, EVP_sha256(), sha256_buf, &sha256_len) == 1);
  X509_free(cert);
  if (!ok) return false;
  if (x5t_b64url) *x5t_b64url = base64url_encode(sha1_buf, sha1_len);
  if (x5t_s256_b64url) {
    *x5t_s256_b64url = base64url_encode(sha256_buf, sha256_len);
  }
  return true;
}

// Discovers Google Application Default Credentials JSON from
// $GOOGLE_APPLICATION_CREDENTIALS or
// $HOME/.config/gcloud/application_default_credentials.json.
bool read_google_adc_json(std::string *body_out, std::string *path_out,
                          std::string *error) {
  std::vector<std::string> candidates;
  const char *env_path = std::getenv("GOOGLE_APPLICATION_CREDENTIALS");
  if (env_path && env_path[0] != '\0') {
    candidates.emplace_back(env_path);
  } else {
    const char *home = std::getenv("HOME");
    if (home && home[0] != '\0') {
      candidates.emplace_back(
          std::string(home) +
          "/.config/gcloud/application_default_credentials.json");
    }
  }
  if (candidates.empty()) {
    if (error) {
      *error = "env_auth enabled but GOOGLE_APPLICATION_CREDENTIALS and HOME "
               "are unset";
    }
    return false;
  }
  std::string last_err;
  for (const auto &p : candidates) {
    if (read_small_file(p, body_out, &last_err)) {
      if (path_out) *path_out = p;
      return true;
    }
  }
  if (error) {
    *error = "env_auth failed to load Google ADC credentials: " + last_err;
  }
  return false;
}

bool resolve_onedrive_region(std::string_view region, std::string *auth_host,
                             std::string *graph_origin,
                             std::string *canonical_region) {
  std::string r = to_lower_ascii(region);
  if (r.empty() || r == "global" || r == "worldwide") {
    *auth_host = "https://login.microsoftonline.com";
    *graph_origin = "https://graph.microsoft.com";
    *canonical_region = r.empty() ? "" : "global";
    return true;
  }
  if (r == "cn" || r == "china" || r == "21vianet") {
    *auth_host = "https://login.chinacloudapi.cn";
    *graph_origin = "https://microsoftgraph.chinacloudapi.cn";
    *canonical_region = "cn";
    return true;
  }
  if (r == "us" || r == "usgov" || r == "us_gov") {
    *auth_host = "https://login.microsoftonline.us";
    *graph_origin = "https://graph.microsoft.us";
    *canonical_region = "us";
    return true;
  }
  if (r == "us_dod" || r == "dod") {
    *auth_host = "https://login.microsoftonline.us";
    *graph_origin = "https://dod-graph.microsoft.us";
    *canonical_region = "us_dod";
    return true;
  }
  if (r == "de" || r == "germany") {
    *auth_host = "https://login.microsoftonline.de";
    *graph_origin = "https://graph.microsoft.de";
    *canonical_region = "de";
    return true;
  }
  return false;
}

std::string expand_google_scope_list(std::string_view raw) {
  std::string result;
  size_t i = 0;
  while (i < raw.size()) {
    while (i < raw.size() &&
           (std::isspace(static_cast<unsigned char>(raw[i])) ||
            raw[i] == ',')) {
      i++;
    }
    if (i >= raw.size()) break;
    size_t start = i;
    while (i < raw.size() &&
           !std::isspace(static_cast<unsigned char>(raw[i])) &&
           raw[i] != ',') {
      i++;
    }
    std::string_view tok = raw.substr(start, i - start);
    std::string expanded;
    if (tok.rfind("http://", 0) == 0 || tok.rfind("https://", 0) == 0) {
      expanded.assign(tok.data(), tok.size());
    } else if (tok == "drive") {
      expanded = "https://www.googleapis.com/auth/drive";
    } else if (tok == "drive.readonly") {
      expanded = "https://www.googleapis.com/auth/drive.readonly";
    } else if (tok == "drive.file") {
      expanded = "https://www.googleapis.com/auth/drive.file";
    } else if (tok == "drive.appfolder" || tok == "drive.appdata") {
      expanded = "https://www.googleapis.com/auth/drive.appdata";
    } else if (tok == "drive.metadata.readonly") {
      expanded = "https://www.googleapis.com/auth/drive.metadata.readonly";
    } else if (tok == "drive.metadata") {
      expanded = "https://www.googleapis.com/auth/drive.metadata";
    } else if (tok == "drive.photos.readonly") {
      expanded = "https://www.googleapis.com/auth/drive.photos.readonly";
    } else if (tok == "drive.labels") {
      expanded = "https://www.googleapis.com/auth/drive.labels";
    } else if (tok == "drive.labels.readonly") {
      expanded = "https://www.googleapis.com/auth/drive.labels.readonly";
    } else if (tok == "drive.scripts") {
      expanded = "https://www.googleapis.com/auth/drive.scripts";
    } else if (tok == "drive.activity.readonly") {
      expanded = "https://www.googleapis.com/auth/drive.activity.readonly";
    } else {
      expanded.assign(tok.data(), tok.size());
    }
    if (!result.empty()) result += ' ';
    result += expanded;
  }
  return result;
}

}  // namespace

int CloudDriveConfig::finalize(std::string *error) {
  if (provider == Provider::kUnknown) {
    *error =
        "\"provider\" must be \"onedrive\", \"gdrive\", \"baidu\", or \"s3\"";
    return -EINVAL;
  }

  auth_mode = to_lower_ascii(auth_mode);
  if (auth_mode.empty()) auth_mode = "oauth";
  if (auth_mode != "oauth" && auth_mode != "client_credentials") {
    *error = "\"auth_mode\" must be \"oauth\" or \"client_credentials\"";
    return -EINVAL;
  }

  bool use_service_account =
      provider == Provider::kGoogleDrive &&
      (!service_account_file.empty() || !service_account_credentials.empty() ||
       !service_account_dir.empty());
  const bool use_client_creds =
      provider == Provider::kOneDrive && auth_mode == "client_credentials";
  const bool use_azure_cert =
      use_client_creds && !client_cert_file.empty() &&
      !client_cert_key_file.empty();
  if (auth_mode == "client_credentials" && provider != Provider::kOneDrive) {
    *error = "\"auth_mode\":\"client_credentials\" is only supported for OneDrive";
    return -EINVAL;
  }

  std::string adc_sa_json;
  bool use_adc_special = false;
  if (provider == Provider::kGoogleDrive && !use_service_account && env_auth &&
      refresh_token.empty()) {
    std::string adc_body, adc_path;
    const char *explicit_adc_env = std::getenv("GOOGLE_APPLICATION_CREDENTIALS");
    if (!gcp_metadata_url.empty()) {
      use_adc_special = true;
    } else if (read_google_adc_json(&adc_body, &adc_path, error)) {
      auto adc_doc = parse_json(adc_body);
      if (!adc_doc) {
        *error = "Google ADC file is not valid JSON: " + adc_path;
        return -EINVAL;
      }
      std::string adc_type = to_lower_ascii(json_str(adc_doc["type"]));
      if (adc_type == "service_account" ||
          (!json_str(adc_doc["client_email"]).empty() &&
           !json_str(adc_doc["private_key"]).empty())) {
        use_service_account = true;
        adc_sa_json = std::move(adc_body);
      } else if (adc_type == "authorized_user" ||
                 !json_str(adc_doc["refresh_token"]).empty()) {
        if (client_id.empty()) client_id = json_str(adc_doc["client_id"]);
        if (client_secret.empty()) {
          client_secret = json_str(adc_doc["client_secret"]);
        }
        if (refresh_token.empty()) {
          refresh_token = json_str(adc_doc["refresh_token"]);
        }
      } else if (adc_type == "impersonated_service_account" ||
                 adc_type == "external_account") {
        use_adc_special = true;
        if (scope.empty()) scope = kGoogleDefaultScope;
      } else {
        *error = "unsupported Google ADC credential type \"" + adc_type +
                 "\" in " + adc_path;
        return -EINVAL;
      }
    } else if (explicit_adc_env && explicit_adc_env[0] != '\0') {
      return -EINVAL;
    } else {
      // No local ADC file and no explicit broken GOOGLE_APPLICATION_CREDENTIALS:
      // allow GCP Compute Metadata Server fallback at runtime.
      error->clear();
      use_adc_special = true;
    }
  }

  const bool baidu_access_token_only =
      provider == Provider::kBaidu && refresh_token.empty() &&
      !access_token.empty();
  const bool baidu_cookie_only =
      provider == Provider::kBaidu && refresh_token.empty() &&
      access_token.empty() && !cookie_bduss.empty();
  const bool baidu_online_api =
      provider == Provider::kBaidu && use_online_api;
  const bool is_s3 = (provider == Provider::kS3);

  if (use_service_account) {
    std::string sa_email, sa_pk, sa_kid, sa_token_uri;
    bool loaded = false;
    if (!service_account_credentials.empty()) {
      loaded = parse_service_account_json(service_account_credentials,
                                          "service_account_credentials",
                                          &sa_email, &sa_pk, &sa_kid,
                                          &sa_token_uri, error);
    } else if (!service_account_file.empty()) {
      loaded = load_service_account_fields(service_account_file, &sa_email,
                                           &sa_pk, &sa_kid, &sa_token_uri,
                                           error);
    } else if (!service_account_dir.empty()) {
      std::vector<std::string> sa_files;
      if (!list_service_account_dir_files(service_account_dir, &sa_files,
                                          error)) {
        return -EINVAL;
      }
      std::string last_err;
      for (const auto &f : sa_files) {
        std::string f_err;
        if (load_service_account_fields(f, &sa_email, &sa_pk, &sa_kid,
                                        &sa_token_uri, &f_err)) {
          loaded = true;
          break;
        }
        last_err = std::move(f_err);
      }
      if (!loaded && error) {
        *error = last_err.empty()
                     ? "no valid service account JSON found in service_account_dir"
                     : last_err;
      }
    } else if (!adc_sa_json.empty()) {
      loaded = parse_service_account_json(adc_sa_json, "env_auth ADC",
                                          &sa_email, &sa_pk, &sa_kid,
                                          &sa_token_uri, error);
    }
    if (!loaded) {
      return -EINVAL;
    }
    if (client_id.empty()) client_id = sa_email;
    if (token_url.empty()) {
      token_url = sa_token_uri.empty() ? kGoogleTokenUrl : sa_token_uri;
    }
    if (scope.empty()) scope = kGoogleDefaultScope;
  } else if (use_adc_special) {
    if (token_url.empty()) token_url = kGoogleTokenUrl;
    if (scope.empty()) scope = kGoogleDefaultScope;
  } else if (use_client_creds) {
    if (client_id.empty()) {
      *error = "\"client_id\" is required";
      return -EINVAL;
    }
    if (!use_azure_cert && client_secret.empty()) {
      *error = "\"client_secret\" (or \"client_cert_file\" + "
               "\"client_cert_key_file\") is required for client_credentials auth";
      return -EINVAL;
    }
    if (use_azure_cert) {
      std::string cert_pem, key_pem;
      if (!read_small_file(client_cert_file, &cert_pem, error) ||
          !read_small_file(client_cert_key_file, &key_pem, error)) {
        return -EINVAL;
      }
      std::string x5t, x5t256;
      if (!compute_x509_thumbprints(cert_pem, &x5t, &x5t256)) {
        *error = "invalid X.509 certificate in client_cert_file";
        return -EINVAL;
      }
    }
    if (tenant_id.empty() && token_url.empty()) {
      *error = "\"tenant_id\" (or \"token_url\") is required for "
               "client_credentials auth";
      return -EINVAL;
    }
    if (drive_id.empty() && site_id.empty() && user_id.empty() &&
        tenant_url.empty()) {
      *error = "one of \"drive_id\", \"site_id\", \"user_id\", or "
               "\"tenant_url\" is required for client_credentials auth";
      return -EINVAL;
    }
  } else if (baidu_access_token_only || baidu_cookie_only || is_s3) {
    // Access-token-only / Cookie (Baidu) or AWS Signature V4 static key (S3).
  } else if (baidu_online_api) {
    if (refresh_token.empty() && access_token.empty()) {
      *error = "\"refresh_token\" or \"access_token\" is required for "
               "use_online_api";
      return -EINVAL;
    }
  } else {
    if (client_id.empty()) {
      *error = "\"client_id\" is required";
      return -EINVAL;
    }
    if (refresh_token.empty()) {
      *error = "\"refresh_token\" is required";
      return -EINVAL;
    }
  }

  if (provider == Provider::kGoogleDrive) {
    if (!use_service_account && !use_adc_special && client_secret.empty()) {
      *error = "\"client_secret\" is required for Google Drive";
      return -EINVAL;
    }
    if (shared_with_me && trashed_only) {
      *error = "\"shared_with_me\" and \"trashed_only\" are mutually exclusive";
      return -EINVAL;
    }
    if (use_app_data_folder) {
      if (!team_drive_id.empty() || shared_with_me || trashed_only) {
        *error = "\"use_app_data_folder\" cannot be combined with "
                 "team_drive_id, shared_with_me, or trashed_only";
        return -EINVAL;
      }
      if (root_folder_id.empty()) root_folder_id = "appDataFolder";
    }
    // Parse Google Drive folder URLs pasted into root_folder_id:
    //   https://drive.google.com/drive/folders/<id>?resourcekey=<rk>
    //   https://drive.google.com/drive/u/0/folders/<id>?resourcekey=<rk>
    if (root_folder_id.rfind("http://", 0) == 0 ||
        root_folder_id.rfind("https://", 0) == 0) {
      size_t fpos = root_folder_id.find("/folders/");
      if (fpos != std::string::npos) {
        size_t id_start = fpos + 9;
        size_t id_end = root_folder_id.find_first_of("?/#", id_start);
        std::string extracted_id =
            id_end == std::string::npos
                ? root_folder_id.substr(id_start)
                : root_folder_id.substr(id_start, id_end - id_start);
        if (resource_key.empty()) {
          size_t qpos = root_folder_id.find('?', id_start);
          if (qpos != std::string::npos) {
            std::string query = to_lower_ascii(root_folder_id.substr(qpos + 1));
            size_t rkpos = query.find("resourcekey=");
            if (rkpos != std::string::npos) {
              size_t orig_rk = qpos + 1 + rkpos + 12;
              size_t rkend = root_folder_id.find_first_of("&#", orig_rk);
              resource_key =
                  rkend == std::string::npos
                      ? root_folder_id.substr(orig_rk)
                      : root_folder_id.substr(orig_rk, rkend - orig_rk);
            }
          }
        }
        if (!extracted_id.empty()) {
          root_folder_id = std::move(extracted_id);
        }
      }
    }
    if (token_url.empty()) token_url = kGoogleTokenUrl;
    if (api_base_url.empty()) api_base_url = kGoogleApiBase;
    if (upload_base_url.empty()) upload_base_url = kGoogleUploadBase;
    if (!scope.empty()) {
      scope = expand_google_scope_list(scope);
    }
  } else if (provider == Provider::kBaidu) {
    if (!baidu_access_token_only && !baidu_cookie_only && !baidu_online_api &&
        client_secret.empty()) {
      *error = "\"client_secret\" is required for Baidu Netdisk";
      return -EINVAL;
    }
    download_api = to_lower_ascii(download_api);
    if (download_api.empty()) download_api = "official";
    if (download_api != "official" && download_api != "crack" &&
        download_api != "crack_video") {
      *error = "\"download_api\" must be \"official\", \"crack\", or "
               "\"crack_video\"";
      return -EINVAL;
    }
    if (token_url.empty()) token_url = kBaiduTokenUrl;
    if (api_base_url.empty()) api_base_url = kBaiduApiBase;
    if (upload_base_url.empty()) upload_base_url = kBaiduUploadBase;
  } else if (provider == Provider::kS3) {
    if (s3_endpoint.empty() && !api_base_url.empty()) {
      s3_endpoint = api_base_url;
    }
    // Parse and normalize comma/semicolon-separated S3 endpoints.
    std::vector<std::string> eps;
    size_t pos = 0;
    while (pos < s3_endpoint.size()) {
      while (pos < s3_endpoint.size() &&
             (s3_endpoint[pos] == ',' || s3_endpoint[pos] == ';' ||
              std::isspace(static_cast<unsigned char>(s3_endpoint[pos])))) {
        pos++;
      }
      size_t start = pos;
      while (pos < s3_endpoint.size() && s3_endpoint[pos] != ',' &&
             s3_endpoint[pos] != ';' &&
             !std::isspace(static_cast<unsigned char>(s3_endpoint[pos]))) {
        pos++;
      }
      if (pos > start) {
        std::string ep =
            strip_trailing_slash(s3_endpoint.substr(start, pos - start));
        const bool is_http = (ep.size() > 7 && ep.compare(0, 7, "http://") == 0);
        const bool is_https =
            (ep.size() > 8 && ep.compare(0, 8, "https://") == 0);
        const bool is_rdma =
            (ep.size() > 7 &&
             (ep.compare(0, 7, "rdma://") == 0 ||
              ep.compare(0, 7, "roce://") == 0));
        if (!is_http && !is_https && !is_rdma) {
          *error = "\"s3_endpoint\" entry \"" + ep +
                   "\" must start with http://, https://, rdma://, or roce://";
          return -EINVAL;
        }
        size_t host_start = is_https ? 8 : 7;
        size_t host_end = ep.find('/', host_start);
        if (host_end != std::string::npos) {
          ep = ep.substr(0, host_end);
        }
        if (ep.size() <= host_start) {
          *error = "\"s3_endpoint\" contains an empty host";
          return -EINVAL;
        }
        eps.push_back(std::move(ep));
      }
    }
    if (eps.empty()) {
      *error = "\"s3_endpoint\" (or \"api_base_url\") is required for S3";
      return -EINVAL;
    }
    s3_endpoint.clear();
    for (size_t i = 0; i < eps.size(); i++) {
      if (i > 0) s3_endpoint.push_back(',');
      s3_endpoint += eps[i];
    }
    api_base_url = eps.front();

    s3_bucket = strip_leading_slash(strip_trailing_slash(s3_bucket));
    if (s3_bucket.empty() || s3_bucket.find('/') != std::string::npos) {
      *error = "\"s3_bucket\" must be a non-empty bucket name without '/'";
      return -EINVAL;
    }
    if (s3_prefix.empty() && !root_folder_id.empty()) {
      s3_prefix = root_folder_id;
    }
    if (s3_prefix_url_encoded && !s3_prefix_decoded_ && !s3_prefix.empty()) {
      // P78 (G71-P2-17): Strict single-pass %HH decode preserving '+' literally
      // and rejecting malformed escapes or embedded NUL (%00).
      auto hex_val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
      };
      std::string decoded;
      decoded.reserve(s3_prefix.size());
      for (size_t i = 0; i < s3_prefix.size();) {
        if (s3_prefix[i] == '%') {
          if (i + 2 >= s3_prefix.size()) {
            *error = "\"s3_prefix\" contains truncated percent-escape";
            return -EINVAL;
          }
          int hi = hex_val(s3_prefix[i + 1]);
          int lo = hex_val(s3_prefix[i + 2]);
          if (hi < 0 || lo < 0) {
            *error = "\"s3_prefix\" contains malformed percent-escape";
            return -EINVAL;
          }
          unsigned char ch = static_cast<unsigned char>((hi << 4) | lo);
          if (ch == 0) {
            *error = "\"s3_prefix\" contains disallowed %00 escape";
            return -EINVAL;
          }
          decoded.push_back(static_cast<char>(ch));
          i += 3;
        } else {
          decoded.push_back(s3_prefix[i++]);
        }
      }
      s3_prefix = std::move(decoded);
      s3_prefix_decoded_ = true;
    }
    s3_prefix = strip_leading_slash(strip_trailing_slash(s3_prefix));
    if (s3_region.empty()) {
      s3_region = region.empty() ? "us-east-1" : region;
    }
    // P17 (P0-7) + P75 (G71-P1-05): Adopt IRSA/OIDC environment variables
    // (AWS EKS or Volcengine VKE/TRN) when no static or explicit dynamic
    // credential source was specified.
    if (s3_access_key.empty() && s3_credentials_file.empty() &&
        s3_web_identity_token_file.empty() && s3_role_arn.empty() &&
        !s3_use_imdsv2) {
      const char *env_tok = std::getenv("AWS_WEB_IDENTITY_TOKEN_FILE");
      const char *env_arn = std::getenv("AWS_ROLE_ARN");
      if ((!env_tok || env_tok[0] == '\0') && (!env_arn || env_arn[0] == '\0')) {
        env_tok = std::getenv("VOLCENGINE_OIDC_TOKEN_FILE");
        env_arn = std::getenv("VOLCENGINE_ROLE_TRN");
      }
      if (env_tok && env_tok[0] != '\0' && env_arn && env_arn[0] != '\0') {
        s3_web_identity_token_file = env_tok;
        s3_role_arn = env_arn;
        if (s3_sts_endpoint.empty()) {
          const char *env_sts = std::getenv("VOLCENGINE_STS_ENDPOINT");
          if (env_sts && env_sts[0] != '\0') s3_sts_endpoint = env_sts;
        }
        if (s3_role_session_name.empty()) {
          const char *env_sess = std::getenv("VOLCENGINE_ROLE_SESSION_NAME");
          if (env_sess && env_sess[0] != '\0') s3_role_session_name = env_sess;
        }
      }
    }
    if (!s3_web_identity_token_file.empty() != !s3_role_arn.empty()) {
      *error =
          "\"s3_web_identity_token_file\" and \"s3_role_arn\" must both be set";
      return -EINVAL;
    }
    const bool has_oidc =
        !s3_web_identity_token_file.empty() && !s3_role_arn.empty();
    if (has_oidc) {
      if (s3_role_session_name.empty()) {
        s3_role_session_name = "ossfs2-session";
      }
      if (s3_sts_endpoint.empty()) {
        const bool is_volc_trn = (s3_role_arn.compare(0, 4, "trn:") == 0);
        s3_sts_endpoint = is_volc_trn
                              ? "https://sts.volcengineapi.com"
                              : ("https://sts." + s3_region + ".amazonaws.com");
      } else {
        s3_sts_endpoint = strip_trailing_slash(s3_sts_endpoint);
      }
    }
    if (s3_use_imdsv2) {
      if (s3_imds_endpoint.empty()) {
        s3_imds_endpoint = "http://169.254.169.254";
      } else {
        s3_imds_endpoint = strip_trailing_slash(s3_imds_endpoint);
      }
    }
    const bool has_dynamic_creds =
        !s3_credentials_file.empty() || has_oidc || s3_use_imdsv2;
    if (!has_dynamic_creds) {
      if (s3_access_key.empty()) {
        *error = "\"s3_access_key\" is required for S3";
        return -EINVAL;
      }
      if (s3_secret_key.empty()) {
        *error = "\"s3_secret_key\" is required for S3";
        return -EINVAL;
      }
    }
  } else {
    std::string auth_host, graph_origin, canon_region;
    if (!resolve_onedrive_region(region, &auth_host, &graph_origin,
                                 &canon_region)) {
      *error = "\"region\" must be \"global\", \"cn\", \"us\", \"us_dod\", or "
               "\"de\"";
      return -EINVAL;
    }
    region = canon_region;
    std::string tenant = tenant_id.empty() ? "common" : url_encode(tenant_id);
    if (token_url.empty()) {
      token_url = auth_host + "/" + tenant + "/oauth2/v2.0/token";
    }
    if (api_base_url.empty()) {
      std::string ver =
          strip_leading_slash(strip_trailing_slash(tenant_api_version));
      if (!tenant_url.empty()) {
        std::string base = strip_trailing_slash(tenant_url);
        const bool is_sharepoint_host =
            to_lower_ascii(base).find("sharepoint.") != std::string::npos;
        if (!ver.empty()) {
          api_base_url = base + "/" + ver;
        } else if (is_sharepoint_host &&
                   base.find("/_api/") == std::string::npos) {
          // Non-admin SharePoint tenant URLs expose the OneDrive v2.0 REST API
          // under /_api/v2.0 (works for both root tenant and /sites/<name>).
          api_base_url = base + "/_api/v2.0";
        } else if (url_has_path(base)) {
          api_base_url = base;
        } else {
          api_base_url = base + "/v1.0";
        }
      } else {
        api_base_url = graph_origin + "/" + (ver.empty() ? "v1.0" : ver);
      }
    }
    if (scope.empty()) {
      if (use_client_creds) {
        std::string resource_origin = graph_origin;
        if (!tenant_url.empty()) {
          std::string base = strip_trailing_slash(tenant_url);
          if (to_lower_ascii(base).find("sharepoint.") != std::string::npos) {
            size_t scheme_end = base.find("://");
            if (scheme_end != std::string::npos) {
              size_t host_end = base.find('/', scheme_end + 3);
              resource_origin = (host_end == std::string::npos)
                                    ? base
                                    : base.substr(0, host_end);
            }
          }
        }
        scope = resource_origin + "/.default";
      } else {
        scope = std::string(kOneDriveDefaultScope);
      }
    }
  }
  api_base_url = strip_trailing_slash(api_base_url);
  upload_base_url = strip_trailing_slash(upload_base_url);

  if (provider == Provider::kBaidu) {
    if (upload_chunk_size == 0 ||
        (!upload_chunk_size_explicit &&
         upload_chunk_size == 10ULL * 1024 * 1024)) {
      upload_chunk_size = kBaiduDefaultSlice;
    }
  } else if (provider == Provider::kGoogleDrive) {
    upload_chunk_size = std::min(upload_chunk_size, kGoogleMaxChunk);
    upload_chunk_size =
        upload_chunk_size / kGoogleChunkAlign * kGoogleChunkAlign;
    if (upload_chunk_size == 0) upload_chunk_size = kGoogleChunkAlign;
    if (!upload_cutoff_explicit && upload_cutoff == 4ULL * 1024 * 1024) {
      upload_cutoff = 5ULL * 1024 * 1024;
    }
    if (upload_cutoff > 5ULL * 1024 * 1024) {
      upload_cutoff = 5ULL * 1024 * 1024;
    }
  } else if (provider == Provider::kS3) {
    if (!upload_chunk_size_explicit &&
        upload_chunk_size == 10ULL * 1024 * 1024) {
      upload_chunk_size = kS3DefaultMultipartPartSize;
    }
    upload_chunk_size = std::clamp<uint64_t>(
        upload_chunk_size, kS3MinMultipartPartSize, kS3MaxMultipartPartSize);
    if (!upload_cutoff_explicit && upload_cutoff == 4ULL * 1024 * 1024) {
      upload_cutoff = kS3DefaultUploadCutoff;
    }
    if (upload_cutoff > kS3MaxSinglePutSize) {
      upload_cutoff = kS3MaxSinglePutSize;
    }
  } else {
    upload_chunk_size = std::min(upload_chunk_size, kOneDriveMaxChunk);
    upload_chunk_size =
        upload_chunk_size / kOneDriveChunkAlign * kOneDriveChunkAlign;
    if (upload_chunk_size == 0) upload_chunk_size = kOneDriveChunkAlign;
    if (upload_cutoff > kOneDriveMaxSimpleUpload) {
      upload_cutoff = kOneDriveMaxSimpleUpload;
    }
  }
  link_scope = to_lower_ascii(link_scope);
  if (link_scope.empty()) link_scope = "anonymous";
  if (link_scope != "anonymous" && link_scope != "organization" &&
      link_scope != "users") {
    *error = "\"link_scope\" must be \"anonymous\", \"organization\", or "
             "\"users\"";
    return -EINVAL;
  }
  link_type = to_lower_ascii(link_type);
  if (link_type.empty()) link_type = "view";
  if (link_type != "view" && link_type != "edit" && link_type != "embed") {
    *error = "\"link_type\" must be \"view\", \"edit\", or \"embed\"";
    return -EINVAL;
  }
  if (upload_slice_timeout_sec > 3600) {
    upload_slice_timeout_sec = 3600;
  }
  hash_type = to_lower_ascii(hash_type);
  if (hash_type.empty()) hash_type = "auto";
  if (hash_type != "auto" && hash_type != "quickxor" && hash_type != "md5" &&
      hash_type != "sha1" && hash_type != "sha256" && hash_type != "crc32" &&
      hash_type != "none") {
    *error = "\"hash_type\" must be \"auto\", \"quickxor\", \"md5\", \"sha1\", "
             "\"sha256\", \"crc32\", or \"none\"";
    return -EINVAL;
  }
  custom_host = strip_trailing_slash(custom_host);
  if (list_chunk == 0) list_chunk = 1000;
  if (list_chunk > 1000) list_chunk = 1000;
  if (upload_concurrency == 0) upload_concurrency = 4;
  if (upload_concurrency > 16) upload_concurrency = 16;
  if (baidu_prefetch_streams == 0) baidu_prefetch_streams = 4;
  if (baidu_prefetch_streams > 8) baidu_prefetch_streams = 8;
  if (baidu_stream_precreate_slots == 0) baidu_stream_precreate_slots = 256;
  if (baidu_stream_precreate_slots > 2048) baidu_stream_precreate_slots = 2048;
  if (read_cache_download_streams == 0) read_cache_download_streams = 1;
  if (read_cache_download_streams > 8) read_cache_download_streams = 8;
  network_profile = to_lower_ascii(network_profile);
  if (network_profile.empty()) network_profile = "default";
  if (network_profile != "default" && network_profile != "intranet") {
    *error = "\"network_profile\" must be \"default\" or \"intranet\"";
    return -EINVAL;
  }
  const bool is_intranet = (network_profile == "intranet");
  if (is_intranet) {
    if (!parallel_download_concurrency_explicit) {
      parallel_download_concurrency = 16;
    }
    if (!parallel_download_chunk_size_explicit) {
      parallel_download_chunk_size = 16ULL * 1024 * 1024;
    }
    if (!http_bulk_use_http1_explicit) {
      http_bulk_use_http1 = true;
    }
  }
  if (parallel_download_concurrency == 0) parallel_download_concurrency = 1;
  if (parallel_download_concurrency > 32) parallel_download_concurrency = 32;
  if (parallel_download_chunk_size == 0) {
    parallel_download_chunk_size = 4ULL * 1024 * 1024;
  }
  if (parallel_download_chunk_size > 64ULL * 1024 * 1024) {
    parallel_download_chunk_size = 64ULL * 1024 * 1024;
  }
  if (http_io_buffer_size == 0) {
    http_io_buffer_size = is_intranet ? (512ULL * 1024) : (256ULL * 1024);
  } else {
    http_io_buffer_size = std::clamp<uint64_t>(
        http_io_buffer_size, 64ULL * 1024, 4ULL * 1024 * 1024);
  }
  if (http_max_host_connections == 0) {
    http_max_host_connections = is_intranet ? 64 : 16;
  } else if (http_max_host_connections > 512) {
    http_max_host_connections = 512;
  }
  if (http_max_cached_connections == 0) {
    http_max_cached_connections = is_intranet ? 256 : 64;
  } else if (http_max_cached_connections > 1024) {
    http_max_cached_connections = 1024;
  }
  if (http_max_cached_connections < http_max_host_connections) {
    http_max_cached_connections = http_max_host_connections;
  }
  if (curl_multi_shards == 0) {
    // Each ossfs2 background Photon vCPU already owns its own nested-epoll
    // CurlHttpTransport (0 cross-thread hops); explicit >1 splits into OS threads.
    curl_multi_shards = 1;
  } else if (curl_multi_shards > 16) {
    curl_multi_shards = 16;
  }
  constexpr uint32_t kMaxSockBuf = 64U * 1024 * 1024;
  if (http_sock_rcvbuf > kMaxSockBuf) http_sock_rcvbuf = kMaxSockBuf;
  if (http_sock_sndbuf > kMaxSockBuf) http_sock_sndbuf = kMaxSockBuf;
  if (parallel_download_max_bytes == 0) {
    parallel_download_max_bytes = 256ULL * 1024 * 1024;
  }
  if (small_file_prefetch_max_size == 0) {
    small_file_prefetch_max_size = 4ULL * 1024 * 1024;
  }
  small_file_prefetch_max_size = std::clamp<uint64_t>(
      small_file_prefetch_max_size, 64ULL * 1024, 32ULL * 1024 * 1024);
  if (small_file_prefetch_count > 64) small_file_prefetch_count = 64;
  if (small_file_prefetch_concurrency == 0) {
    small_file_prefetch_concurrency = 1;
  }
  if (small_file_prefetch_concurrency > 16) {
    small_file_prefetch_concurrency = 16;
  }
  if (read_wait_ms > 5000) read_wait_ms = 5000;
  if (write_wait_ms > 5000) write_wait_ms = 5000;
  if (read_cache_read_ahead > 64ULL * 1024 * 1024) {
    read_cache_read_ahead = 64ULL * 1024 * 1024;
  }
  if (async_writeback_concurrency == 0) async_writeback_concurrency = 1;
  if (async_writeback_concurrency > 16) async_writeback_concurrency = 16;
  if (tps_limit > 0 && tps_burst == 0) tps_burst = tps_limit;
  if (read_cache_block_size == 0) {
    read_cache_block_size = 1024ULL * 1024;
  } else {
    constexpr uint64_t kMinReadCacheBlock = 64ULL * 1024;
    constexpr uint64_t kMaxReadCacheBlock = 16ULL * 1024 * 1024;
    uint64_t clamped = std::clamp<uint64_t>(
        read_cache_block_size, kMinReadCacheBlock, kMaxReadCacheBlock);
    uint64_t pow2 = kMinReadCacheBlock;
    while (pow2 * 2 <= clamped) pow2 *= 2;
    read_cache_block_size = pow2;
  }
  {
    constexpr uint64_t kMinAdaptiveChunk = 1024ULL * 1024;
    constexpr uint64_t kMaxAdaptiveChunk = 128ULL * 1024 * 1024;
    if (adaptive_prefetch_initial_size == 0) {
      adaptive_prefetch_initial_size = 2ULL * 1024 * 1024;
    }
    if (adaptive_prefetch_max_size == 0) {
      adaptive_prefetch_max_size = 64ULL * 1024 * 1024;
    }
    adaptive_prefetch_initial_size =
        std::clamp<uint64_t>(adaptive_prefetch_initial_size, kMinAdaptiveChunk,
                             kMaxAdaptiveChunk) /
        kMinAdaptiveChunk * kMinAdaptiveChunk;
    adaptive_prefetch_max_size =
        std::clamp<uint64_t>(adaptive_prefetch_max_size,
                             adaptive_prefetch_initial_size,
                             kMaxAdaptiveChunk) /
        kMinAdaptiveChunk * kMinAdaptiveChunk;
    if (adaptive_prefetch_max_size < adaptive_prefetch_initial_size) {
      adaptive_prefetch_max_size = adaptive_prefetch_initial_size;
    }
    if (random_refill_unit > 0) {
      constexpr uint64_t kMinRefillUnit = 64ULL * 1024;
      constexpr uint64_t kMaxRefillUnit = 1024ULL * 1024;
      random_refill_unit =
          std::clamp<uint64_t>(random_refill_unit, kMinRefillUnit,
                               kMaxRefillUnit) /
          kMinRefillUnit * kMinRefillUnit;
    }
  }
  {
    const uint64_t provider_cap =
        (provider == Provider::kOneDrive) ? 20ULL : 100ULL;
    if (batch_meta_refresh_max_size == 0) {
      batch_meta_refresh_max_size = 20;
    }
    batch_meta_refresh_max_size =
        std::clamp<uint64_t>(batch_meta_refresh_max_size, 1ULL, provider_cap);
    if (batch_meta_refresh_coalesce_ms > 500) {
      batch_meta_refresh_coalesce_ms = 500;
    }
  }
  {
    register_rdma_http_transport_factories();
    http_transport = to_lower_ascii(http_transport);
    if (http_transport == "http3" || http_transport == "h3") {
      http_transport = "curl";
      enable_http3 = true;
      enable_http2 = true;
    } else if (http_transport == "http2" || http_transport == "h2") {
      http_transport = "curl";
      enable_http2 = true;
    } else if (http_transport.empty()) {
      http_transport = (enable_http2 || enable_http3) ? "curl" : "photon";
    } else if (http_transport == "photon" && (enable_http2 || enable_http3)) {
      http_transport = "curl";
    } else if (http_transport != "photon" && http_transport != "curl" &&
               !has_custom_http_transport_factory(http_transport)) {
      *error =
          "\"http_transport\" must be \"photon\", \"curl\", \"http2\", \"http3\", or a registered custom transport";
      return -EINVAL;
    }
    upload_conflict_behavior = to_lower_ascii(upload_conflict_behavior);
    if (upload_conflict_behavior.empty()) upload_conflict_behavior = "replace";
    if (upload_conflict_behavior != "replace" &&
        upload_conflict_behavior != "rename" &&
        upload_conflict_behavior != "fail") {
      *error = "\"upload_conflict_behavior\" must be \"replace\", \"rename\", "
               "or \"fail\"";
      return -EINVAL;
    }
    crypt_filename_encryption = to_lower_ascii(crypt_filename_encryption);
    if (crypt_filename_encryption.empty()) {
      crypt_filename_encryption = "standard";
    }
    if (crypt_filename_encryption != "standard" &&
        crypt_filename_encryption != "off") {
      *error =
          "\"crypt_filename_encryption\" must be \"standard\" or \"off\"";
      return -EINVAL;
    }
    crypt_format = to_lower_ascii(crypt_format);
    if (crypt_format.empty()) {
      crypt_format = "v2";
    }
    if (crypt_format != "v2" && crypt_format != "v1") {
      *error = "\"crypt_format\" must be \"v2\" or \"v1\"";
      return -EINVAL;
    }
    s3_checksum_mode = to_lower_ascii(s3_checksum_mode);
    if (s3_checksum_mode.empty()) {
      s3_checksum_mode = "none";
    } else if (s3_checksum_mode == "crc64-nvme" ||
               s3_checksum_mode == "crc64_nvme") {
      s3_checksum_mode = "crc64nvme";
    }
    if (s3_checksum_mode != "none" && s3_checksum_mode != "crc32c" &&
        s3_checksum_mode != "crc64nvme") {
      *error =
          "\"s3_checksum_mode\" must be \"none\", \"crc32c\", or \"crc64nvme\"";
      return -EINVAL;
    }
    s3_sse_mode = to_lower_ascii(s3_sse_mode);
    if (s3_sse_mode.empty()) {
      s3_sse_mode = "none";
    } else if (s3_sse_mode == "aes256") {
      s3_sse_mode = "sse-s3";
    } else if (s3_sse_mode == "aws:kms" || s3_sse_mode == "kms") {
      s3_sse_mode = "sse-kms";
    } else if (s3_sse_mode == "ssec") {
      s3_sse_mode = "sse-c";
    }
    if (s3_sse_mode != "none" && s3_sse_mode != "sse-s3" &&
        s3_sse_mode != "sse-kms" && s3_sse_mode != "sse-c") {
      *error =
          "\"s3_sse_mode\" must be \"none\", \"sse-s3\", \"sse-kms\", or \"sse-c\"";
      return -EINVAL;
    }
    if (s3_sse_mode == "sse-c") {
      if (s3_sse_c_key.empty() && s3_sse_c_key_file.empty()) {
        *error =
            "\"s3_sse_c_key\" or \"s3_sse_c_key_file\" is required for sse-c";
        return -EINVAL;
      }
      if (!s3_sse_c_key.empty()) {
        std::string norm_b64, norm_md5, sse_err;
        if (!S3SseManager::validate_and_normalize_ssec_key(
                s3_sse_c_key, s3_sse_c_key_md5, &norm_b64, &norm_md5,
                &sse_err)) {
          *error = sse_err;
          return -EINVAL;
        }
        secure_zeroize_string(norm_b64);
        secure_zeroize_string(norm_md5);
      }
      // P37-13: Reject plaintext http:// endpoints for SSE-C unless explicitly
      // opted in via s3_allow_insecure_ssec_http=true (never leak raw AES key).
      if (!s3_allow_insecure_ssec_http && !s3_endpoint.empty()) {
        size_t pos = 0;
        while (pos <= s3_endpoint.size()) {
          size_t comma = s3_endpoint.find(',', pos);
          std::string tok = (comma == std::string::npos)
                                ? s3_endpoint.substr(pos)
                                : s3_endpoint.substr(pos, comma - pos);
          while (!tok.empty() &&
                 (tok.front() == ' ' || tok.front() == '\t')) {
            tok.erase(tok.begin());
          }
          std::string low = to_lower_ascii(tok);
          if (!low.empty() && low.rfind("https://", 0) != 0) {
            *error =
                "SSE-C requires https:// endpoint (set "
                "\"s3_allow_insecure_ssec_http\": true only for local testing)";
            return -EINVAL;
          }
          if (comma == std::string::npos) break;
          pos = comma + 1;
        }
      }
    }
  }
  if (streaming_upload_chunk_size > 0) {
    if (provider == Provider::kGoogleDrive) {
      streaming_upload_chunk_size =
          std::min(streaming_upload_chunk_size, kGoogleMaxChunk);
      streaming_upload_chunk_size =
          streaming_upload_chunk_size / kGoogleChunkAlign * kGoogleChunkAlign;
      if (streaming_upload_chunk_size == 0) {
        streaming_upload_chunk_size = kGoogleChunkAlign;
      }
    } else if (provider == Provider::kOneDrive) {
      constexpr uint64_t kOneDriveStreamAlign = 320ULL * 1024;
      streaming_upload_chunk_size =
          std::min(streaming_upload_chunk_size, kOneDriveMaxChunk);
      streaming_upload_chunk_size =
          streaming_upload_chunk_size / kOneDriveStreamAlign *
          kOneDriveStreamAlign;
      if (streaming_upload_chunk_size == 0) {
        streaming_upload_chunk_size = kOneDriveStreamAlign;
      }
    } else if (provider == Provider::kS3) {
      streaming_upload_chunk_size =
          std::clamp<uint64_t>(streaming_upload_chunk_size,
                               kS3MinMultipartPartSize, kS3MaxMultipartPartSize);
    }
  }
  if (hedged_read_delay_ms > 60000) hedged_read_delay_ms = 60000;
  if (hedged_read_max_ratio < 0.0) hedged_read_max_ratio = 0.0;
  if (hedged_read_max_ratio > 0.5) hedged_read_max_ratio = 0.5;
  if (adaptive_concurrency_min < 1) adaptive_concurrency_min = 1;
  if (adaptive_concurrency_min > 64) adaptive_concurrency_min = 64;
  if (adaptive_concurrency_max > 0) {
    if (adaptive_concurrency_max > 128) adaptive_concurrency_max = 128;
    if (adaptive_concurrency_max < adaptive_concurrency_min) {
      adaptive_concurrency_max = adaptive_concurrency_min;
    }
  }
  if (footer_prefetch_size > 0) {
    if (footer_prefetch_size < 16ULL * 1024) footer_prefetch_size = 16ULL * 1024;
    if (footer_prefetch_size > 16ULL * 1024 * 1024) {
      footer_prefetch_size = 16ULL * 1024 * 1024;
    }
  }
  if (range_coalesce_gap_bytes > 16ULL * 1024 * 1024) {
    range_coalesce_gap_bytes = 16ULL * 1024 * 1024;
  }
  if (range_coalesce_window_ms < 1) range_coalesce_window_ms = 1;
  if (range_coalesce_window_ms > 50) range_coalesce_window_ms = 50;
  read_cache_compress = to_lower_ascii(read_cache_compress);
  if (read_cache_compress.empty()) read_cache_compress = "off";
  if (read_cache_compress != "off" && read_cache_compress != "auto" &&
      read_cache_compress != "lz4") {
    *error = "\"read_cache_compress\" must be \"off\", \"auto\", or \"lz4\"";
    return -EINVAL;
  }
  if (shm_ring_arena_bytes < 1024ULL * 1024) {
    shm_ring_arena_bytes = 1024ULL * 1024;
  }
  if (shm_ring_arena_bytes > 128ULL * 1024 * 1024) {
    shm_ring_arena_bytes = 128ULL * 1024 * 1024;
  }
  if (peer_cache_timeout_ms < 10) peer_cache_timeout_ms = 10;
  if (peer_cache_timeout_ms > 5000) peer_cache_timeout_ms = 5000;
  return 0;
}

std::string CloudDriveConfig::to_json() const {
  auto field = [](std::string_view k, std::string_view v) {
    std::string out = "  \"";
    out.append(k);
    out += "\": \"";
    out += json_escape(v);
    out += "\"";
    return out;
  };
  auto num = [](std::string_view k, uint64_t v) {
    std::string out = "  \"";
    out.append(k);
    out += "\": ";
    out += std::to_string(v);
    return out;
  };
  auto boolean = [](std::string_view k, bool v) {
    std::string out = "  \"";
    out.append(k);
    out += "\": ";
    out += v ? "true" : "false";
    return out;
  };

  std::vector<std::string> lines;
  lines.push_back(field("provider", provider_name(provider)));
  if (provider != Provider::kS3 || !client_id.empty()) {
    lines.push_back(field("client_id", client_id));
  }
  if (!client_secret.empty())
    lines.push_back(field("client_secret", client_secret));
  if (!refresh_token.empty())
    lines.push_back(field("refresh_token", refresh_token));
  if (!access_token.empty() && access_token_expiry > 0) {
    lines.push_back(field("access_token", access_token));
    lines.push_back(field("expiry", format_rfc3339_utc(access_token_expiry)));
  }
  if (provider != Provider::kS3 || !token_url.empty()) {
    lines.push_back(field("token_url", token_url));
  }
  if (!scope.empty()) lines.push_back(field("scope", scope));
  lines.push_back(field("api_base_url", api_base_url));
  if (provider == Provider::kS3) {
    if (!s3_endpoint.empty()) lines.push_back(field("s3_endpoint", s3_endpoint));
    if (!s3_bucket.empty()) lines.push_back(field("s3_bucket", s3_bucket));
    if (!s3_prefix.empty()) {
      lines.push_back(field(
          "s3_prefix",
          s3_prefix_url_encoded ? url_encode(s3_prefix, /*keep_slash=*/true)
                                : s3_prefix));
    }
    if (s3_prefix_url_encoded) {
      lines.push_back(boolean("s3_prefix_url_encoded", true));
    }
    if (s3_part_update_enabled) {
      lines.push_back(boolean("s3_part_update_enabled", true));
    }
    if (has_default_uid) {
      lines.push_back(num("default_uid", default_uid));
    }
    if (has_default_gid) {
      lines.push_back(num("default_gid", default_gid));
    }
    if (!s3_region.empty()) lines.push_back(field("s3_region", s3_region));
    if (!s3_access_key.empty()) {
      lines.push_back(field("s3_access_key", s3_access_key));
    }
    if (!s3_secret_key.empty()) {
      lines.push_back(field("s3_secret_key", s3_secret_key));
    }
    if (!s3_session_token.empty()) {
      lines.push_back(field("s3_session_token", s3_session_token));
    }
    if (!s3_path_style) lines.push_back(boolean("s3_path_style", false));
    if (!s3_unsigned_payload) {
      lines.push_back(boolean("s3_unsigned_payload", false));
    }
    if (s3_auto_create_bucket) {
      lines.push_back(boolean("s3_auto_create_bucket", true));
    }
    if (!s3_conditional_read) {
      lines.push_back(boolean("s3_conditional_read", false));
    }
    if (!s3_verify_ambiguous_complete) {
      lines.push_back(boolean("s3_verify_ambiguous_complete", false));
    }
    if (s3_try_native_rename) {
      lines.push_back(boolean("s3_try_native_rename", true));
    }
    if (!s3_preserve_http_meta_on_replace) {
      lines.push_back(boolean("s3_preserve_http_meta_on_replace", false));
    }
    if (!s3_credentials_file.empty()) {
      lines.push_back(field("s3_credentials_file", s3_credentials_file));
    }
    if (s3_cred_reload_interval_sec > 0) {
      lines.push_back(
          num("s3_cred_reload_interval_sec", s3_cred_reload_interval_sec));
    }
    if (!s3_web_identity_token_file.empty()) {
      lines.push_back(
          field("s3_web_identity_token_file", s3_web_identity_token_file));
    }
    if (!s3_role_arn.empty()) {
      lines.push_back(field("s3_role_arn", s3_role_arn));
    }
    if (!s3_role_session_name.empty()) {
      lines.push_back(field("s3_role_session_name", s3_role_session_name));
    }
    if (!s3_sts_endpoint.empty()) {
      lines.push_back(field("s3_sts_endpoint", s3_sts_endpoint));
    }
    if (s3_use_imdsv2) {
      lines.push_back(boolean("s3_use_imdsv2", true));
    }
    if (!s3_imds_endpoint.empty()) {
      lines.push_back(field("s3_imds_endpoint", s3_imds_endpoint));
    }
    if (!s3_imds_role_name.empty()) {
      lines.push_back(field("s3_imds_role_name", s3_imds_role_name));
    }
    if (async_meta_writeback) {
      lines.push_back(boolean("async_meta_writeback", true));
    }
    if (s3_complete_dir_cache) {
      lines.push_back(boolean("s3_complete_dir_cache", true));
    }
    if (!s3_checksum_mode.empty() && s3_checksum_mode != "none") {
      lines.push_back(field("s3_checksum_mode", s3_checksum_mode));
    }
    if (s3_conditional_create) {
      lines.push_back(boolean("s3_conditional_create", true));
    }
    if (s3_hardlink_anchor_alias) {
      lines.push_back(boolean("s3_hardlink_anchor_alias", true));
    }
    if (!s3_sse_mode.empty() && s3_sse_mode != "none") {
      lines.push_back(field("s3_sse_mode", s3_sse_mode));
    }
    if (!s3_sse_kms_key_id.empty()) {
      lines.push_back(field("s3_sse_kms_key_id", s3_sse_kms_key_id));
    }
    // Never serialize raw inline s3_sse_c_key to disk/diagnostic JSON.
    if (!s3_sse_c_key_file.empty()) {
      lines.push_back(field("s3_sse_c_key_file", s3_sse_c_key_file));
    }
    if (!s3_sse_c_key_md5.empty()) {
      lines.push_back(field("s3_sse_c_key_md5", s3_sse_c_key_md5));
    }
    if (s3_allow_insecure_ssec_http) {
      lines.push_back(boolean("s3_allow_insecure_ssec_http", true));
    }
    if (!s3_storage_class.empty()) {
      lines.push_back(field("s3_storage_class", s3_storage_class));
    }
    if (s3_reject_versioned_bucket) {
      lines.push_back(boolean("s3_reject_versioned_bucket", true));
    }
    if (!s3_symlink_mode.empty() && s3_symlink_mode != "compat") {
      lines.push_back(field("s3_symlink_mode", s3_symlink_mode));
    }
    if (s3_fast_fail_sec > 0) {
      lines.push_back(num("s3_fast_fail_sec", s3_fast_fail_sec));
    }
  }
  if (!upload_base_url.empty())
    lines.push_back(field("upload_base_url", upload_base_url));
  if (!drive_id.empty()) lines.push_back(field("drive_id", drive_id));
  if (!drive_type.empty()) lines.push_back(field("drive_type", drive_type));
  if (!root_folder_id.empty())
    lines.push_back(field("root_folder_id", root_folder_id));
  if (!region.empty()) lines.push_back(field("region", region));
  if (!tenant_id.empty()) lines.push_back(field("tenant_id", tenant_id));
  if (!site_id.empty()) lines.push_back(field("site_id", site_id));
  if (!user_id.empty()) lines.push_back(field("user_id", user_id));
  if (!auth_mode.empty() && auth_mode != "oauth") {
    lines.push_back(field("auth_mode", auth_mode));
  }
  if (expose_remote_items) {
    lines.push_back(boolean("expose_remote_items", true));
  }
  if (hard_delete) lines.push_back(boolean("hard_delete", true));
  if (no_versions) lines.push_back(boolean("no_versions", true));
  if (encode_filenames) lines.push_back(boolean("encode_filenames", true));
  if (ignore_office_hash) lines.push_back(boolean("ignore_office_hash", true));
  if (skip_hash_check) lines.push_back(boolean("skip_hash_check", true));
  if (av_override) lines.push_back(boolean("av_override", true));
  if (bypass_shared_lock) {
    lines.push_back(boolean("bypass_shared_lock", true));
  }
  if (sharepoint_max_path_len != 400) {
    lines.push_back(num("sharepoint_max_path_len", sharepoint_max_path_len));
  }
  if (strict_sharepoint_path_check) {
    lines.push_back(boolean("strict_sharepoint_path_check", true));
  }
  uint64_t default_cutoff = (provider == Provider::kGoogleDrive)
                                ? (5ULL * 1024 * 1024)
                                : ((provider == Provider::kS3)
                                       ? kS3DefaultUploadCutoff
                                       : (4ULL * 1024 * 1024));
  if (upload_cutoff_explicit || upload_cutoff != default_cutoff) {
    lines.push_back(num("upload_cutoff", upload_cutoff));
  }
  if (!hash_type.empty() && hash_type != "auto") {
    lines.push_back(field("hash_type", hash_type));
  }
  if (!custom_host.empty()) {
    lines.push_back(field("custom_host", custom_host));
  }
  if (!tenant_url.empty()) {
    lines.push_back(field("tenant_url", tenant_url));
  }
  if (!tenant_api_version.empty()) {
    lines.push_back(field("tenant_api_version", tenant_api_version));
  }
  if (!link_scope.empty() && link_scope != "anonymous") {
    lines.push_back(field("link_scope", link_scope));
  }
  if (!link_type.empty() && link_type != "view") {
    lines.push_back(field("link_type", link_type));
  }
  if (!link_password.empty()) {
    lines.push_back(field("link_password", link_password));
  }
  lines.push_back(boolean("use_trash", use_trash));
  if (export_google_docs) {
    lines.push_back(boolean("export_google_docs", true));
  }
  if (!export_formats.empty()) {
    lines.push_back(field("export_formats", export_formats));
  }
  if (!import_formats.empty()) {
    lines.push_back(field("import_formats", import_formats));
  }
  if (allow_import_name_change) {
    lines.push_back(boolean("allow_import_name_change", true));
  }
  if (expose_shortcuts) {
    lines.push_back(boolean("expose_shortcuts", true));
  }
  if (!gdrive_symlink_mode.empty() && gdrive_symlink_mode != "auto") {
    lines.push_back(field("gdrive_symlink_mode", gdrive_symlink_mode));
  }
  if (!team_drive_id.empty()) {
    lines.push_back(field("team_drive_id", team_drive_id));
  }
  if (acknowledge_abuse) lines.push_back(boolean("acknowledge_abuse", true));
  if (stop_on_upload_limit) {
    lines.push_back(boolean("stop_on_upload_limit", true));
  }
  if (stop_on_download_limit) {
    lines.push_back(boolean("stop_on_download_limit", true));
  }
  if (keep_revision_forever) {
    lines.push_back(boolean("keep_revision_forever", true));
  }
  if (starred_only) lines.push_back(boolean("starred_only", true));
  if (skip_dangling_shortcuts) {
    lines.push_back(boolean("skip_dangling_shortcuts", true));
  }
  if (!resource_key.empty()) {
    lines.push_back(field("resource_key", resource_key));
  }
  if (!quota_user.empty()) lines.push_back(field("quota_user", quota_user));
  if (!service_account_file.empty()) {
    lines.push_back(field("service_account_file", service_account_file));
  }
  if (!service_account_credentials.empty()) {
    lines.push_back(
        field("service_account_credentials", service_account_credentials));
  }
  if (env_auth) lines.push_back(boolean("env_auth", true));
  if (!impersonate.empty()) lines.push_back(field("impersonate", impersonate));
  if (metadata_owner) lines.push_back(boolean("metadata_owner", true));
  if (metadata_permissions) {
    lines.push_back(boolean("metadata_permissions", true));
  }
  if (metadata_labels) lines.push_back(boolean("metadata_labels", true));
  if (shared_with_me) lines.push_back(boolean("shared_with_me", true));
  if (trashed_only) lines.push_back(boolean("trashed_only", true));
  if (copy_shortcut_content) {
    lines.push_back(boolean("copy_shortcut_content", true));
  }
  if (skip_checksum_gphotos) {
    lines.push_back(boolean("skip_checksum_gphotos", true));
  }
  if (auth_owner_only) lines.push_back(boolean("auth_owner_only", true));
  if (use_created_date) lines.push_back(boolean("use_created_date", true));
  if (use_shared_date) lines.push_back(boolean("use_shared_date", true));
  if (size_as_quota) lines.push_back(boolean("size_as_quota", true));
  if (!fast_list_bug_fix) {
    lines.push_back(boolean("fast_list_bug_fix", false));
  }
  if (list_chunk != 1000) {
    lines.push_back(num("list_chunk", list_chunk));
  }
  if (upload_concurrency != 4) {
    lines.push_back(num("upload_concurrency", upload_concurrency));
  }
  if (low_bandwidth_upload_mode) {
    lines.push_back(boolean("low_bandwidth_upload_mode", true));
  }
  if (upload_slice_timeout_sec > 0) {
    lines.push_back(num("upload_slice_timeout_sec", upload_slice_timeout_sec));
  }
  if (!use_dynamic_upload_api) {
    lines.push_back(boolean("use_dynamic_upload_api", false));
  }
  lines.push_back(boolean("tls_verify", tls_verify));
  if (!ca_file.empty()) lines.push_back(field("ca_file", ca_file));
  lines.push_back(num("dir_cache_ttl_sec", dir_cache_ttl_sec));
  lines.push_back(num("file_cache_ttl_sec", file_cache_ttl_sec));
  if (provider != Provider::kBaidu || upload_chunk_size_explicit ||
      upload_chunk_size != kBaiduDefaultSlice) {
    lines.push_back(num("upload_chunk_size", upload_chunk_size));
  }
  if (fast_list) lines.push_back(boolean("fast_list", true));
  if (change_poll_interval_sec > 0) {
    lines.push_back(num("change_poll_interval_sec", change_poll_interval_sec));
  }
  if (!journal_dir.empty()) lines.push_back(field("journal_dir", journal_dir));
  if (!recover_on_mount) lines.push_back(boolean("recover_on_mount", false));
  if (journal_min_free_bytes != 64ULL * 1024 * 1024) {
    lines.push_back(num("journal_min_free_bytes", journal_min_free_bytes));
  }
  if (journal_max_failed_entries != 100) {
    lines.push_back(
        num("journal_max_failed_entries", journal_max_failed_entries));
  }
  if (async_writeback) {
    lines.push_back(boolean("async_writeback", true));
    lines.push_back(
        num("async_writeback_concurrency", async_writeback_concurrency));
    lines.push_back(num("async_writeback_max_pending_bytes",
                        async_writeback_max_pending_bytes));
    lines.push_back(num("async_writeback_flush_on_unmount_sec",
                        async_writeback_flush_on_unmount_sec));
    if (async_writeback_delay_sec > 0) {
      lines.push_back(
          num("async_writeback_delay_sec", async_writeback_delay_sec));
    }
  }
  if (read_cache) {
    lines.push_back(boolean("read_cache", true));
    if (!read_cache_dir.empty()) {
      lines.push_back(field("read_cache_dir", read_cache_dir));
    }
    lines.push_back(num("read_cache_max_bytes", read_cache_max_bytes));
    lines.push_back(num("read_cache_block_size", read_cache_block_size));
    if (read_cache_max_age_sec > 0) {
      lines.push_back(num("read_cache_max_age_sec", read_cache_max_age_sec));
    }
    if (read_cache_read_ahead > 0) {
      lines.push_back(num("read_cache_read_ahead", read_cache_read_ahead));
    }
    if (!parallel_download) {
      lines.push_back(boolean("parallel_download", false));
    }
    if (parallel_download_threshold != 16ULL * 1024 * 1024) {
      lines.push_back(
          num("parallel_download_threshold", parallel_download_threshold));
    }
    if (parallel_download_concurrency != 4) {
      lines.push_back(
          num("parallel_download_concurrency", parallel_download_concurrency));
    }
    if (parallel_download_chunk_size != 4ULL * 1024 * 1024) {
      lines.push_back(
          num("parallel_download_chunk_size", parallel_download_chunk_size));
    }
    if (parallel_download_max_bytes != 256ULL * 1024 * 1024) {
      lines.push_back(
          num("parallel_download_max_bytes", parallel_download_max_bytes));
    }
    if (!small_file_prefetch) {
      lines.push_back(boolean("small_file_prefetch", false));
    }
    if (small_file_prefetch_max_size != 4ULL * 1024 * 1024) {
      lines.push_back(
          num("small_file_prefetch_max_size", small_file_prefetch_max_size));
    }
    if (small_file_prefetch_count != 8) {
      lines.push_back(
          num("small_file_prefetch_count", small_file_prefetch_count));
    }
    if (small_file_prefetch_concurrency != 4) {
      lines.push_back(num("small_file_prefetch_concurrency",
                          small_file_prefetch_concurrency));
    }
  }
  if (persist_meta_cache) {
    lines.push_back(boolean("persist_meta_cache", true));
    if (!meta_cache_path.empty()) {
      lines.push_back(field("meta_cache_path", meta_cache_path));
    }
    lines.push_back(num("meta_cache_max_age_sec", meta_cache_max_age_sec));
  }
  if (tps_limit > 0) {
    lines.push_back(num("tps_limit", tps_limit));
    lines.push_back(num("tps_burst", tps_burst));
  }
  if (!adaptive_prefetch) {
    lines.push_back(boolean("adaptive_prefetch", false));
  }
  if (adaptive_prefetch_initial_size != 2ULL * 1024 * 1024) {
    lines.push_back(
        num("adaptive_prefetch_initial_size", adaptive_prefetch_initial_size));
  }
  if (adaptive_prefetch_max_size != 64ULL * 1024 * 1024) {
    lines.push_back(
        num("adaptive_prefetch_max_size", adaptive_prefetch_max_size));
  }
  if (random_refill_unit > 0) {
    lines.push_back(num("random_refill_unit", random_refill_unit));
  }
  if (!batch_meta_refresh) {
    lines.push_back(boolean("batch_meta_refresh", false));
  }
  if (batch_meta_refresh_max_size != 20) {
    lines.push_back(
        num("batch_meta_refresh_max_size", batch_meta_refresh_max_size));
  }
  if (batch_meta_refresh_coalesce_ms > 0) {
    lines.push_back(
        num("batch_meta_refresh_coalesce_ms", batch_meta_refresh_coalesce_ms));
  }
  if (batch_meta_refresh_async_siblings) {
    lines.push_back(boolean("batch_meta_refresh_async_siblings", true));
  }
  if (streaming_upload) {
    lines.push_back(boolean("streaming_upload", true));
  }
  if (streaming_upload_chunk_size > 0) {
    lines.push_back(
        num("streaming_upload_chunk_size", streaming_upload_chunk_size));
  }
  if (streaming_upload_min_size > 0) {
    lines.push_back(
        num("streaming_upload_min_size", streaming_upload_min_size));
  }
  if (streaming_upload_min_parts > 0) {
    lines.push_back(
        num("streaming_upload_min_parts", streaming_upload_min_parts));
  }
  if (new_dir_complete_cache_ttl_sec != 60) {
    lines.push_back(num("new_dir_complete_cache_ttl_sec",
                        new_dir_complete_cache_ttl_sec));
  }
  if (auto_resource_budget) {
    lines.push_back(boolean("auto_resource_budget", true));
  }
  if (!http_transport.empty() && http_transport != "photon") {
    lines.push_back(field("http_transport", http_transport));
  }
  if (enable_http2) {
    lines.push_back(boolean("enable_http2", true));
  }
  if (use_socketio_changes) {
    lines.push_back(boolean("use_socketio_changes", true));
  }
  if (async_fast_list) {
    lines.push_back(boolean("async_fast_list", true));
  }
  if (fast_list_max_dirs > 0) {
    lines.push_back(num("fast_list_max_dirs", fast_list_max_dirs));
  }
  if (fast_list_max_items > 0) {
    lines.push_back(num("fast_list_max_items", fast_list_max_items));
  }
  if (stale_while_revalidate) {
    lines.push_back(boolean("stale_while_revalidate", true));
  }
  if (baidu_prefetch_streams != 4) {
    lines.push_back(num("baidu_prefetch_streams", baidu_prefetch_streams));
  }
  if (baidu_stream_precreate_slots != 256) {
    lines.push_back(
        num("baidu_stream_precreate_slots", baidu_stream_precreate_slots));
  }
  if (read_cache_download_streams != 1) {
    lines.push_back(
        num("read_cache_download_streams", read_cache_download_streams));
  }
  if (read_wait_ms > 0) {
    lines.push_back(num("read_wait_ms", read_wait_ms));
  }
  if (write_wait_ms > 0) {
    lines.push_back(num("write_wait_ms", write_wait_ms));
  }
  if (max_http_inflight > 0) {
    lines.push_back(num("max_http_inflight", max_http_inflight));
  }
  if (max_host_inflight > 0) {
    lines.push_back(num("max_host_inflight", max_host_inflight));
  }
  if (!link_expiration.empty()) {
    lines.push_back(field("link_expiration", link_expiration));
  }
  if (expose_onenote_files) {
    lines.push_back(boolean("expose_onenote_files", true));
  }
  if (!share_url.empty()) lines.push_back(field("share_url", share_url));
  if (od_defer_commit) lines.push_back(boolean("od_defer_commit", true));
  if (!client_cert_file.empty()) {
    lines.push_back(field("client_cert_file", client_cert_file));
  }
  if (!client_cert_key_file.empty()) {
    lines.push_back(field("client_cert_key_file", client_cert_key_file));
  }
  if (!service_account_dir.empty()) {
    lines.push_back(field("service_account_dir", service_account_dir));
  }
  if (!gcp_metadata_url.empty()) {
    lines.push_back(field("gcp_metadata_url", gcp_metadata_url));
  }
  if (use_app_data_folder) {
    lines.push_back(boolean("use_app_data_folder", true));
  }
  if (use_domain_admin_access) {
    lines.push_back(boolean("use_domain_admin_access", true));
  }
  if (!include_labels.empty()) {
    lines.push_back(field("include_labels", include_labels));
  }
  if (show_all_gdocs) lines.push_back(boolean("show_all_gdocs", true));
  if (use_generate_ids) lines.push_back(boolean("use_generate_ids", true));
  if (expose_lost_and_found) {
    lines.push_back(boolean("expose_lost_and_found", true));
  }
  if (!download_api.empty() && download_api != "official") {
    lines.push_back(field("download_api", download_api));
  }
  if (!custom_crack_ua.empty()) {
    lines.push_back(field("custom_crack_ua", custom_crack_ua));
  }
  if (baidu_search_lookup) {
    lines.push_back(boolean("baidu_search_lookup", true));
  }
  if (use_online_api) lines.push_back(boolean("use_online_api", true));
  if (!api_url_address.empty()) {
    lines.push_back(field("api_url_address", api_url_address));
  }
  if (!admin_socket_path.empty()) {
    lines.push_back(field("admin_socket_path", admin_socket_path));
  }
  if (offline_fallback) lines.push_back(boolean("offline_fallback", true));
  if (bwlimit_up > 0) lines.push_back(num("bwlimit_up", bwlimit_up));
  if (bwlimit_down > 0) lines.push_back(num("bwlimit_down", bwlimit_down));
  if (normalize_unicode_nfc) {
    lines.push_back(boolean("normalize_unicode_nfc", true));
  }
  if (case_insensitive) lines.push_back(boolean("case_insensitive", true));
  if (vfs_block_norm_dupes) {
    lines.push_back(boolean("vfs_block_norm_dupes", true));
  }
  if (negative_cache_ttl_sec > 0) {
    lines.push_back(num("negative_cache_ttl_sec", negative_cache_ttl_sec));
  }
  if (read_cache_fsync) lines.push_back(boolean("read_cache_fsync", true));
  if (read_stall_timeout_sec > 0) {
    lines.push_back(num("read_stall_timeout_sec", read_stall_timeout_sec));
  }
  if (random_pick_sa) lines.push_back(boolean("random_pick_sa", true));
  if (rolling_sa) lines.push_back(boolean("rolling_sa", true));
  if (fast_list_flat) lines.push_back(boolean("fast_list_flat", true));
  if (!filter_personal_vault) {
    lines.push_back(boolean("filter_personal_vault", false));
  }
  if (mv_keep_target) lines.push_back(boolean("mv_keep_target", true));
  if (v2_download_min_size > 0) {
    lines.push_back(num("v2_download_min_size", v2_download_min_size));
  }
  if (!special_folder.empty()) {
    lines.push_back(field("special_folder", special_folder));
  }
  if (!upload_conflict_behavior.empty() &&
      upload_conflict_behavior != "replace") {
    lines.push_back(
        field("upload_conflict_behavior", upload_conflict_behavior));
  }
  if (!cookie_bduss.empty()) {
    lines.push_back(field("cookie_bduss", cookie_bduss));
  }
  if (!cookie_stoken.empty()) {
    lines.push_back(field("cookie_stoken", cookie_stoken));
  }
  if (enable_http3) lines.push_back(boolean("enable_http3", true));
  if (vfs_used_is_size) lines.push_back(boolean("vfs_used_is_size", true));
  if (fast_fingerprint) lines.push_back(boolean("fast_fingerprint", true));
  if (!crypt_password.empty()) {
    lines.push_back(field("crypt_password", crypt_password));
  }
  if (!crypt_salt.empty()) lines.push_back(field("crypt_salt", crypt_salt));
  if (!crypt_filename_encryption.empty() &&
      crypt_filename_encryption != "standard") {
    lines.push_back(
        field("crypt_filename_encryption", crypt_filename_encryption));
  }
  if (!crypt_format.empty() && crypt_format != "v2") {
    lines.push_back(field("crypt_format", crypt_format));
  }
  if (large_file_read_only > 0) {
    lines.push_back(num("large_file_read_only", large_file_read_only));
  }
  if (!ignore_patterns.empty()) {
    lines.push_back(field("ignore_patterns", ignore_patterns));
  }
  if (disk_space_total_size > 0) {
    lines.push_back(num("disk_space_total_size", disk_space_total_size));
  }
  if (no_modtime) lines.push_back(boolean("no_modtime", true));
  if (!network_profile.empty() && network_profile != "default") {
    lines.push_back(field("network_profile", network_profile));
  }
  if (http_io_buffer_size > 0 &&
      http_io_buffer_size !=
          ((network_profile == "intranet") ? (512ULL * 1024)
                                           : (256ULL * 1024))) {
    lines.push_back(num("http_io_buffer_size", http_io_buffer_size));
  }
  if (http_max_host_connections > 0 &&
      http_max_host_connections !=
          ((network_profile == "intranet") ? 64U : 16U)) {
    lines.push_back(
        num("http_max_host_connections", http_max_host_connections));
  }
  if (http_max_cached_connections > 0 &&
      http_max_cached_connections !=
          ((network_profile == "intranet") ? 256U : 64U)) {
    lines.push_back(
        num("http_max_cached_connections", http_max_cached_connections));
  }
  if (curl_multi_shards > 1) {
    lines.push_back(num("curl_multi_shards", curl_multi_shards));
  }
  if (!http_tcp_nodelay) lines.push_back(boolean("http_tcp_nodelay", false));
  if (http_sock_rcvbuf > 0) {
    lines.push_back(num("http_sock_rcvbuf", http_sock_rcvbuf));
  }
  if (http_sock_sndbuf > 0) {
    lines.push_back(num("http_sock_sndbuf", http_sock_sndbuf));
  }
  if (!bind_ips.empty()) lines.push_back(field("bind_ips", bind_ips));
  if (http_bulk_use_http1 != (network_profile == "intranet")) {
    lines.push_back(boolean("http_bulk_use_http1", http_bulk_use_http1));
  }
  if (enable_ktls) lines.push_back(boolean("enable_ktls", true));
  if (!enable_zero_copy) lines.push_back(boolean("enable_zero_copy", false));
  if (enable_net_zerocopy_tx) {
    lines.push_back(boolean("enable_net_zerocopy_tx", true));
  }
  if (!tls_session_cache) lines.push_back(boolean("tls_session_cache", false));
  if (hedged_read_enabled) {
    lines.push_back(boolean("hedged_read_enabled", true));
  }
  if (hedged_read_delay_ms > 0) {
    lines.push_back(num("hedged_read_delay_ms", hedged_read_delay_ms));
  }
  if (hedged_read_max_ratio != 0.05) {
    char rbuf[32];
    std::snprintf(rbuf, sizeof(rbuf), "%.4g", hedged_read_max_ratio);
    lines.push_back(std::string("  \"hedged_read_max_ratio\": ") +
                    std::string(rbuf));
  }
  if (adaptive_concurrency) {
    lines.push_back(boolean("adaptive_concurrency", true));
  }
  if (adaptive_concurrency_min != 2) {
    lines.push_back(num("adaptive_concurrency_min", adaptive_concurrency_min));
  }
  if (adaptive_concurrency_max > 0) {
    lines.push_back(num("adaptive_concurrency_max", adaptive_concurrency_max));
  }
  if (footer_prefetch_size > 0) {
    lines.push_back(num("footer_prefetch_size", footer_prefetch_size));
  }
  if (range_coalesce_gap_bytes > 0) {
    lines.push_back(num("range_coalesce_gap_bytes", range_coalesce_gap_bytes));
  }
  if (range_coalesce_window_ms != 5) {
    lines.push_back(num("range_coalesce_window_ms", range_coalesce_window_ms));
  }
  if (!read_cache_compress.empty() && read_cache_compress != "off") {
    lines.push_back(field("read_cache_compress", read_cache_compress));
  }
  if (!happy_eyeballs) lines.push_back(boolean("happy_eyeballs", false));
  if (http3_early_data) lines.push_back(boolean("http3_early_data", true));
  if (slow_op_threshold_ms > 0) {
    lines.push_back(num("slow_op_threshold_ms", slow_op_threshold_ms));
  }
  if (!shm_ring_socket_path.empty()) {
    lines.push_back(field("shm_ring_socket_path", shm_ring_socket_path));
  }
  if (shm_ring_arena_bytes != 8ULL * 1024 * 1024) {
    lines.push_back(num("shm_ring_arena_bytes", shm_ring_arena_bytes));
  }
  if (metadata_prefetch) lines.push_back(boolean("metadata_prefetch", true));
  if (meta_cache_max_bytes > 0) {
    lines.push_back(num("meta_cache_max_bytes", meta_cache_max_bytes));
  }
  if (!peer_cache_listen_addr.empty()) {
    lines.push_back(field("peer_cache_listen_addr", peer_cache_listen_addr));
  }
  if (!peer_cache_peers.empty()) {
    lines.push_back(field("peer_cache_peers", peer_cache_peers));
  }
  if (peer_cache_timeout_ms != 150) {
    lines.push_back(num("peer_cache_timeout_ms", peer_cache_timeout_ms));
  }
  if (!peer_cache_secret.empty()) {
    lines.push_back(field("peer_cache_secret", peer_cache_secret));
  }
  if (!peer_cache_rdma_dev.empty()) {
    lines.push_back(field("peer_cache_rdma_dev", peer_cache_rdma_dev));
  }
  if (peer_cache_rdma_mr_mb != 64) {
    lines.push_back(num("peer_cache_rdma_mr_mb", peer_cache_rdma_mr_mb));
  }
  if (peer_cache_rdma_qps != 4) {
    lines.push_back(num("peer_cache_rdma_qps", peer_cache_rdma_qps));
  }
  if (peer_cache_rdma_tos != 0) {
    lines.push_back(num("peer_cache_rdma_tos", peer_cache_rdma_tos));
  }
  if (peer_cache_bypass_slow_ms != 80) {
    lines.push_back(
        num("peer_cache_bypass_slow_ms", peer_cache_bypass_slow_ms));
  }
  if (prefetch_otmpfile_spill) {
    lines.push_back(boolean("prefetch_otmpfile_spill", true));
  }
  if (!persist_node_state_path.empty()) {
    lines.push_back(field("persist_node_state_path", persist_node_state_path));
  }
  if (tiered_cache_enabled) {
    lines.push_back(boolean("tiered_cache_enabled", true));
  }
  if (!tiered_cache_chain.empty() && tiered_cache_chain != "auto") {
    lines.push_back(field("tiered_cache_chain", tiered_cache_chain));
  }
  if (tiered_cache_block_size != 1024ULL * 1024) {
    lines.push_back(num("tiered_cache_block_size", tiered_cache_block_size));
  }
  if (shm_cache_enabled) {
    lines.push_back(boolean("shm_cache_enabled", true));
  }
  if (!shm_cache_dir.empty() && shm_cache_dir != "/dev/shm/ossfs2_shm") {
    lines.push_back(field("shm_cache_dir", shm_cache_dir));
  }
  if (!shm_cache_name.empty()) {
    lines.push_back(field("shm_cache_name", shm_cache_name));
  }
  if (shm_cache_max_bytes != 256ULL * 1024 * 1024) {
    lines.push_back(num("shm_cache_max_bytes", shm_cache_max_bytes));
  }
  if (shm_cache_segment_bytes != 64ULL * 1024 * 1024) {
    lines.push_back(num("shm_cache_segment_bytes", shm_cache_segment_bytes));
  }
  if (shm_cache_slab_bytes != 4ULL * 1024 * 1024) {
    lines.push_back(num("shm_cache_slab_bytes", shm_cache_slab_bytes));
  }
  if (shm_cache_shards != 8) {
    lines.push_back(num("shm_cache_shards", shm_cache_shards));
  }
  if (!shm_cache_backend.empty() && shm_cache_backend != "posix_shm") {
    lines.push_back(field("shm_cache_backend", shm_cache_backend));
  }
  if (!shm_cache_evict_policy.empty() && shm_cache_evict_policy != "2q") {
    lines.push_back(field("shm_cache_evict_policy", shm_cache_evict_policy));
  }
  if (!shm_cache_reattach) {
    lines.push_back(boolean("shm_cache_reattach", false));
  }
  if (shm_cache_read_only) {
    lines.push_back(boolean("shm_cache_read_only", true));
  }
  if (shm_cache_reattach_wait_ms > 0) {
    lines.push_back(
        num("shm_cache_reattach_wait_ms", shm_cache_reattach_wait_ms));
  }
  if (!shm_cache_crc32c) {
    lines.push_back(boolean("shm_cache_crc32c", false));
  }
  if (shm_cache_hugepages) {
    lines.push_back(boolean("shm_cache_hugepages", true));
  }
  if (shm_cache_mlock) {
    lines.push_back(boolean("shm_cache_mlock", true));
  }
  if (!shm_cache_async_mlock) {
    lines.push_back(boolean("shm_cache_async_mlock", false));
  }
  if (!shm_cache_async_page_scanner) {
    lines.push_back(boolean("shm_cache_async_page_scanner", false));
  }
  if (shm_cache_ttl_sec > 0) {
    lines.push_back(num("shm_cache_ttl_sec", shm_cache_ttl_sec));
  }
  if (shm_cache_idle_ttl_sec > 0) {
    lines.push_back(num("shm_cache_idle_ttl_sec", shm_cache_idle_ttl_sec));
  }
  if (shm_cache_scope_quota_bytes > 0) {
    lines.push_back(
        num("shm_cache_scope_quota_bytes", shm_cache_scope_quota_bytes));
  }
  if (shm_cache_demote_to_ssd) {
    lines.push_back(boolean("shm_cache_demote_to_ssd", true));
  }
  if (!ssd_cache_crc32c) {
    lines.push_back(boolean("ssd_cache_crc32c", false));
  }
  if (!ssd_cache_engine.empty() && ssd_cache_engine != "sparse_file") {
    lines.push_back(field("ssd_cache_engine", ssd_cache_engine));
  }
  if (!ssd_io_engine.empty() && ssd_io_engine != "posix") {
    lines.push_back(field("ssd_io_engine", ssd_io_engine));
  }
  if (!ssd_device_path.empty()) {
    lines.push_back(field("ssd_device_path", ssd_device_path));
  }
  if (ssd_io_depth != 64) {
    lines.push_back(num("ssd_io_depth", ssd_io_depth));
  }
  if (ssd_io_queues != 4) {
    lines.push_back(num("ssd_io_queues", ssd_io_queues));
  }
  if (ssd_io_uring_sqpoll) {
    lines.push_back(boolean("ssd_io_uring_sqpoll", true));
  }
  if (ssd_io_uring_iopoll) {
    lines.push_back(boolean("ssd_io_uring_iopoll", true));
  }
  if (!ssd_spdk_poll_mode.empty() && ssd_spdk_poll_mode != "hybrid") {
    lines.push_back(field("ssd_spdk_poll_mode", ssd_spdk_poll_mode));
  }
  if (ssd_spdk_reactors != 1) {
    lines.push_back(num("ssd_spdk_reactors", ssd_spdk_reactors));
  }
  if (ssd_spdk_mem_mb != 512) {
    lines.push_back(num("ssd_spdk_mem_mb", ssd_spdk_mem_mb));
  }
  if (ssd_spdk_io_timeout_ms != 5000) {
    lines.push_back(num("ssd_spdk_io_timeout_ms", ssd_spdk_io_timeout_ms));
  }
  if (ssd_spdk_enable_wrr) {
    lines.push_back(boolean("ssd_spdk_enable_wrr", true));
  }
  if (!ssd_admission_policy.empty() && ssd_admission_policy != "always") {
    lines.push_back(field("ssd_admission_policy", ssd_admission_policy));
  }
  if (ssd_watermark_l1_pct != 75) {
    lines.push_back(num("ssd_watermark_l1_pct", ssd_watermark_l1_pct));
  }
  if (ssd_watermark_l2_pct != 90) {
    lines.push_back(num("ssd_watermark_l2_pct", ssd_watermark_l2_pct));
  }
  if (ssd_qos_fg_read_mbps > 0) {
    lines.push_back(num("ssd_qos_fg_read_mbps", ssd_qos_fg_read_mbps));
  }
  if (ssd_qos_bg_write_mbps > 0) {
    lines.push_back(num("ssd_qos_bg_write_mbps", ssd_qos_bg_write_mbps));
  }
  if (ssd_enable_discard) {
    lines.push_back(boolean("ssd_enable_discard", true));
  }
  if (p2p_enabled) {
    lines.push_back(boolean("p2p_enabled", true));
  }
  if (root_fs_enabled) {
    lines.push_back(boolean("root_fs_enabled", true));
  }
  if (!p2p_listen_addr.empty()) {
    lines.push_back(field("p2p_listen_addr", p2p_listen_addr));
  }
  if (!p2p_advertise_addr.empty()) {
    lines.push_back(field("p2p_advertise_addr", p2p_advertise_addr));
  }
  if (!p2p_root_addrs.empty()) {
    lines.push_back(field("p2p_root_addrs", p2p_root_addrs));
  }
  if (!p2p_root_backup_file.empty()) {
    lines.push_back(field("p2p_root_backup_file", p2p_root_backup_file));
  }
  if (!p2p_root_prefix_groups.empty()) {
    lines.push_back(field("p2p_root_prefix_groups", p2p_root_prefix_groups));
  }
  if (!p2p_domain.empty()) {
    lines.push_back(field("p2p_domain", p2p_domain));
  }
  if (!p2p_auth_secret.empty()) {
    lines.push_back(field("p2p_auth_secret", p2p_auth_secret));
  }
  if (p2p_auth_require_hmac) {
    lines.push_back(boolean("p2p_auth_require_hmac", true));
  }
  if (p2p_tls_enabled) {
    lines.push_back(boolean("p2p_tls_enabled", true));
  }
  if (!p2p_tls_cert.empty()) {
    lines.push_back(field("p2p_tls_cert", p2p_tls_cert));
  }
  if (!p2p_tls_key.empty()) {
    lines.push_back(field("p2p_tls_key", p2p_tls_key));
  }
  if (!p2p_tls_ca.empty()) {
    lines.push_back(field("p2p_tls_ca", p2p_tls_ca));
  }
  if (p2p_tls_require_client_cert) {
    lines.push_back(boolean("p2p_tls_require_client_cert", true));
  }
  if (p2p_tls_insecure_skip_verify) {
    lines.push_back(boolean("p2p_tls_insecure_skip_verify", true));
  }
  if (!p2p_wire_compress.empty() && p2p_wire_compress != "auto") {
    lines.push_back(field("p2p_wire_compress", p2p_wire_compress));
  }
  if (!p2p_root_discovery_dns.empty()) {
    lines.push_back(field("p2p_root_discovery_dns", p2p_root_discovery_dns));
  }
  if (p2p_root_discovery_interval_sec != 15) {
    lines.push_back(num("p2p_root_discovery_interval_sec",
                        p2p_root_discovery_interval_sec));
  }
  if (shm_cgroup_auto_shrink) {
    lines.push_back(boolean("shm_cgroup_auto_shrink", true));
  }
  if (shm_cgroup_high_watermark_pct != 85) {
    lines.push_back(num("shm_cgroup_high_watermark_pct",
                        shm_cgroup_high_watermark_pct));
  }
  if (p2p_timeout_ms != 500) {
    lines.push_back(num("p2p_timeout_ms", p2p_timeout_ms));
  }
  if (p2p_peer_soft_timeout_ms != 400) {
    lines.push_back(num("p2p_peer_soft_timeout_ms", p2p_peer_soft_timeout_ms));
  }
  if (p2p_peer_hedge_delay_ms != 120) {
    lines.push_back(num("p2p_peer_hedge_delay_ms", p2p_peer_hedge_delay_ms));
  }
  if (p2p_peer_slow_consecutive_eject != 3) {
    lines.push_back(num("p2p_peer_slow_consecutive_eject",
                        p2p_peer_slow_consecutive_eject));
  }
  if (p2p_root_stripe_bytes != 256ULL * 1024 * 1024) {
    lines.push_back(num("p2p_root_stripe_bytes", p2p_root_stripe_bytes));
  }
  if (p2p_ttl != 8) {
    lines.push_back(num("p2p_ttl", p2p_ttl));
  }
  if (p2p_max_redirects != 8) {
    lines.push_back(num("p2p_max_redirects", p2p_max_redirects));
  }
  if (p2p_blacklist_ttl_sec != 15) {
    lines.push_back(num("p2p_blacklist_ttl_sec", p2p_blacklist_ttl_sec));
  }
  if (p2p_bypass_slow_ms != 150) {
    lines.push_back(num("p2p_bypass_slow_ms", p2p_bypass_slow_ms));
  }
  if (!p2p_rdma_dev.empty()) {
    lines.push_back(field("p2p_rdma_dev", p2p_rdma_dev));
  }
  if (p2p_rdma_mr_mb != 16) {
    lines.push_back(num("p2p_rdma_mr_mb", p2p_rdma_mr_mb));
  }
  if (p2p_rdma_tos != 0) {
    lines.push_back(num("p2p_rdma_tos", p2p_rdma_tos));
  }
  if (p2p_rdma_qps != 8) {
    lines.push_back(num("p2p_rdma_qps", p2p_rdma_qps));
  }
  if (p2p_rdma_gid_idx >= 0) {
    lines.push_back(num("p2p_rdma_gid_idx", p2p_rdma_gid_idx));
  }
  if (!ssd_async_writeback) {
    lines.push_back(boolean("ssd_async_writeback", false));
  }
  if (ssd_admit_min_hits != 1) {
    lines.push_back(num("ssd_admit_min_hits", ssd_admit_min_hits));
  }
  if (ssd_backpressure_high_watermark_pct != 75) {
    lines.push_back(num("ssd_backpressure_high_watermark_pct",
                        ssd_backpressure_high_watermark_pct));
  }
  if (!tiered_cache_adaptive_batch_prefetch) {
    lines.push_back(boolean("tiered_cache_adaptive_batch_prefetch", false));
  }
  if (p2p_heartbeat_interval_sec > 0) {
    lines.push_back(
        num("p2p_heartbeat_interval_sec", p2p_heartbeat_interval_sec));
  }
  if (!p2p_async_root_invalidate) {
    lines.push_back(boolean("p2p_async_root_invalidate", false));
  }
  if (tiered_cache_parallel_fetch != 4) {
    lines.push_back(
        num("tiered_cache_parallel_fetch", tiered_cache_parallel_fetch));
  }
  if (tiered_cache_prefetch_ahead > 0) {
    lines.push_back(
        num("tiered_cache_prefetch_ahead", tiered_cache_prefetch_ahead));
  }
  if (p2p_agent_max_children != 16) {
    lines.push_back(num("p2p_agent_max_children", p2p_agent_max_children));
  }
  if (!p2p_fallback_to_remote) {
    lines.push_back(boolean("p2p_fallback_to_remote", false));
  }

  std::string out = "{\n";
  for (size_t i = 0; i < lines.size(); i++) {
    out += lines[i];
    out += (i + 1 < lines.size()) ? ",\n" : "\n";
  }
  out += "}\n";
  return out;
}

int parse_cloud_drive_config(std::string_view text, CloudDriveConfig *cfg,
                             std::string *error) {
  auto doc = parse_json(text);
  if (!doc) {
    *error = "the config file is not valid JSON";
    return -EINVAL;
  }

  CloudDriveConfig c;
  c.provider = parse_provider(json_str(doc["provider"]));
  c.client_id = json_str(doc["client_id"]);
  c.client_secret = json_str(doc["client_secret"]);

  // Accept the rclone token layout: {"token": {"access_token": ...,
  // "refresh_token": ..., "expiry": "RFC 3339"}}.
  auto tok = doc["token"];
  c.refresh_token = json_str(doc["refresh_token"], json_str(tok["refresh_token"]));
  c.access_token = json_str(doc["access_token"], json_str(tok["access_token"]));
  std::string expiry = json_str(doc["expiry"], json_str(tok["expiry"]));
  struct timespec ts;
  if (!expiry.empty() && parse_rfc3339(expiry, &ts)) {
    c.access_token_expiry = ts.tv_sec;
  }

  c.token_url = json_str(doc["token_url"]);
  c.scope = json_str(doc["scope"]);
  c.scope_explicit = !c.scope.empty();
  c.api_base_url = json_str(doc["api_base_url"]);
  c.upload_base_url = json_str(doc["upload_base_url"]);
  c.drive_id = json_str(doc["drive_id"]);
  c.drive_type = json_str(doc["drive_type"]);
  c.root_folder_id = json_str(doc["root_folder_id"]);
  c.region = json_str(doc["region"]);
  c.tenant_id = json_str(doc["tenant_id"]);
  c.site_id = json_str(doc["site_id"]);
  c.user_id = json_str(doc["user_id"]);
  c.auth_mode = json_str(doc["auth_mode"]);
  c.expose_remote_items = json_bool(doc["expose_remote_items"], false);
  c.hard_delete = json_bool(doc["hard_delete"], false);
  c.no_versions = json_bool(doc["no_versions"], false);
  c.encode_filenames = json_bool(doc["encode_filenames"], false);
  c.ignore_office_hash = json_bool(doc["ignore_office_hash"], false);
  c.skip_hash_check = json_bool(doc["skip_hash_check"], false);
  c.av_override = json_bool(doc["av_override"], false);
  c.bypass_shared_lock = json_bool(doc["bypass_shared_lock"], false);
  c.sharepoint_max_path_len = json_int(doc["sharepoint_max_path_len"], 400);
  c.strict_sharepoint_path_check =
      json_bool(doc["strict_sharepoint_path_check"], false);
  c.upload_cutoff_explicit = static_cast<bool>(doc["upload_cutoff"]);
  int64_t default_cutoff = (c.provider == Provider::kGoogleDrive)
                               ? (5LL * 1024 * 1024)
                               : ((c.provider == Provider::kS3)
                                      ? static_cast<int64_t>(
                                            kS3DefaultUploadCutoff)
                                      : (4LL * 1024 * 1024));
  c.upload_cutoff = json_int(doc["upload_cutoff"], default_cutoff);
  c.hash_type = json_str(doc["hash_type"], "auto");
  c.custom_host = json_str(doc["custom_host"]);
  c.tenant_url = json_str(doc["tenant_url"]);
  c.tenant_api_version = json_str(doc["tenant_api_version"]);
  c.link_scope = json_str(doc["link_scope"], "anonymous");
  c.link_type = json_str(doc["link_type"], "view");
  c.link_password = json_str(doc["link_password"]);
  c.use_trash = json_bool(doc["use_trash"], true);
  c.export_google_docs = json_bool(doc["export_google_docs"], false);
  c.export_formats = json_str(doc["export_formats"]);
  c.import_formats = json_str(doc["import_formats"]);
  c.allow_import_name_change =
      json_bool(doc["allow_import_name_change"], false);
  c.expose_shortcuts = json_bool(doc["expose_shortcuts"], false);
  c.gdrive_symlink_mode =
      to_lower_ascii(json_str(doc["gdrive_symlink_mode"], "auto"));
  if (c.gdrive_symlink_mode != "auto" && c.gdrive_symlink_mode != "posix" &&
      c.gdrive_symlink_mode != "shortcut") {
    c.gdrive_symlink_mode = "auto";
  }
  c.team_drive_id = json_str(doc["team_drive_id"]);
  c.acknowledge_abuse = json_bool(doc["acknowledge_abuse"], false);
  c.stop_on_upload_limit = json_bool(doc["stop_on_upload_limit"], false);
  c.stop_on_download_limit = json_bool(doc["stop_on_download_limit"], false);
  c.keep_revision_forever = json_bool(doc["keep_revision_forever"], false);
  c.starred_only = json_bool(doc["starred_only"], false);
  c.skip_dangling_shortcuts = json_bool(doc["skip_dangling_shortcuts"], false);
  c.resource_key = json_str(doc["resource_key"]);
  c.quota_user = json_str(doc["quota_user"]);
  c.service_account_file = json_str(doc["service_account_file"]);
  c.service_account_credentials = json_str(doc["service_account_credentials"]);
  c.env_auth = json_bool(doc["env_auth"], false);
  c.impersonate = json_str(doc["impersonate"]);
  c.metadata_owner = json_bool(doc["metadata_owner"], false);
  c.metadata_permissions = json_bool(doc["metadata_permissions"], false);
  c.metadata_labels = json_bool(doc["metadata_labels"], false);
  c.shared_with_me = json_bool(doc["shared_with_me"], false);
  c.trashed_only = json_bool(doc["trashed_only"], false);
  c.copy_shortcut_content = json_bool(doc["copy_shortcut_content"], false);
  c.skip_checksum_gphotos = json_bool(doc["skip_checksum_gphotos"], false);
  c.auth_owner_only = json_bool(doc["auth_owner_only"], false);
  c.use_created_date = json_bool(doc["use_created_date"], false);
  c.use_shared_date = json_bool(doc["use_shared_date"], false);
  c.size_as_quota = json_bool(doc["size_as_quota"], false);
  c.fast_list_bug_fix = json_bool(doc["fast_list_bug_fix"], true);
  c.list_chunk = json_int(doc["list_chunk"], 1000);
  c.upload_concurrency = json_int(doc["upload_concurrency"], 4);
  c.low_bandwidth_upload_mode =
      json_bool(doc["low_bandwidth_upload_mode"], false);
  c.upload_slice_timeout_sec = json_int(doc["upload_slice_timeout_sec"], 0);
  c.use_dynamic_upload_api = json_bool(doc["use_dynamic_upload_api"], true);
  c.tls_verify = json_bool(doc["tls_verify"], true);
  c.ca_file = json_str(doc["ca_file"]);
  c.dir_cache_ttl_sec = json_int(doc["dir_cache_ttl_sec"], 300);
  c.change_poll_interval_sec = json_int(doc["change_poll_interval_sec"], 0);
  int64_t default_file_ttl = (c.change_poll_interval_sec > 0) ? 300 : 10;
  c.file_cache_ttl_sec = json_int(doc["file_cache_ttl_sec"], default_file_ttl);
  int64_t default_chunk =
      (c.provider == Provider::kBaidu)
          ? static_cast<int64_t>(kBaiduDefaultSlice)
          : ((c.provider == Provider::kS3)
                 ? static_cast<int64_t>(kS3DefaultMultipartPartSize)
                 : (10LL * 1024 * 1024));
  c.upload_chunk_size_explicit = static_cast<bool>(doc["upload_chunk_size"]);
  c.upload_chunk_size = json_int(doc["upload_chunk_size"], default_chunk);
  c.fast_list = json_bool(doc["fast_list"], false);
  c.journal_dir = json_str(doc["journal_dir"]);
  c.recover_on_mount = json_bool(doc["recover_on_mount"], true);
  c.journal_min_free_bytes =
      json_int(doc["journal_min_free_bytes"], 64LL * 1024 * 1024);
  c.journal_max_failed_entries =
      json_int(doc["journal_max_failed_entries"], 100);
  c.async_writeback = json_bool(doc["async_writeback"], false);
  c.async_writeback_concurrency =
      json_int(doc["async_writeback_concurrency"], 4);
  c.async_writeback_max_pending_bytes = json_int(
      doc["async_writeback_max_pending_bytes"], 512LL * 1024 * 1024);
  c.async_writeback_flush_on_unmount_sec =
      json_int(doc["async_writeback_flush_on_unmount_sec"], 30);
  c.async_writeback_delay_sec =
      json_int(doc["async_writeback_delay_sec"], 0);
  c.read_cache = json_bool(doc["read_cache"], false);
  c.read_cache_dir = json_str(doc["read_cache_dir"]);
  c.read_cache_max_bytes =
      json_int(doc["read_cache_max_bytes"], 2LL * 1024 * 1024 * 1024);
  c.read_cache_block_size =
      json_int(doc["read_cache_block_size"], 1024LL * 1024);
  c.read_cache_max_age_sec = json_int(doc["read_cache_max_age_sec"], 0);
  c.read_cache_read_ahead = json_int(doc["read_cache_read_ahead"], 0);
  c.parallel_download = json_bool(doc["parallel_download"], true);
  c.parallel_download_threshold =
      json_int(doc["parallel_download_threshold"], 16LL * 1024 * 1024);
  c.parallel_download_concurrency_explicit =
      doc["parallel_download_concurrency"].valid();
  c.parallel_download_concurrency = static_cast<uint32_t>(
      json_int(doc["parallel_download_concurrency"], 4));
  c.parallel_download_chunk_size_explicit =
      doc["parallel_download_chunk_size"].valid();
  c.parallel_download_chunk_size =
      json_int(doc["parallel_download_chunk_size"], 4LL * 1024 * 1024);
  c.parallel_download_max_bytes =
      json_int(doc["parallel_download_max_bytes"], 256LL * 1024 * 1024);
  c.small_file_prefetch = json_bool(doc["small_file_prefetch"], true);
  c.small_file_prefetch_max_size =
      json_int(doc["small_file_prefetch_max_size"], 4LL * 1024 * 1024);
  c.small_file_prefetch_count = static_cast<uint32_t>(
      json_int(doc["small_file_prefetch_count"], 8));
  c.small_file_prefetch_concurrency = static_cast<uint32_t>(
      json_int(doc["small_file_prefetch_concurrency"], 4));
  c.persist_meta_cache = json_bool(doc["persist_meta_cache"], false);
  c.meta_cache_path = json_str(doc["meta_cache_path"]);
  c.meta_cache_max_age_sec = json_int(doc["meta_cache_max_age_sec"], 3600);
  c.tps_limit = json_int(doc["tps_limit"], 0);
  c.tps_burst = json_int(doc["tps_burst"], 0);
  c.adaptive_prefetch = json_bool(doc["adaptive_prefetch"], true);
  c.adaptive_prefetch_initial_size =
      json_int(doc["adaptive_prefetch_initial_size"], 2LL * 1024 * 1024);
  c.adaptive_prefetch_max_size =
      json_int(doc["adaptive_prefetch_max_size"], 64LL * 1024 * 1024);
  c.random_refill_unit =
      static_cast<uint64_t>(std::max<int64_t>(0, json_int(doc["random_refill_unit"], 0)));
  c.batch_meta_refresh = json_bool(doc["batch_meta_refresh"], true);
  c.batch_meta_refresh_max_size =
      json_int(doc["batch_meta_refresh_max_size"], 20);
  c.batch_meta_refresh_coalesce_ms =
      json_int(doc["batch_meta_refresh_coalesce_ms"], 0);
  c.batch_meta_refresh_async_siblings =
      json_bool(doc["batch_meta_refresh_async_siblings"], false);
  c.streaming_upload = json_bool(doc["streaming_upload"], false);
  c.streaming_upload_chunk_size =
      json_int(doc["streaming_upload_chunk_size"], 0);
  c.streaming_upload_min_size =
      json_int(doc["streaming_upload_min_size"], 0);
  c.streaming_upload_min_parts = static_cast<uint32_t>(std::clamp<int64_t>(
      json_int(doc["streaming_upload_min_parts"], 0), 0, 16));
  c.new_dir_complete_cache_ttl_sec = static_cast<uint64_t>(std::max<int64_t>(
      0, json_int(doc["new_dir_complete_cache_ttl_sec"], 60)));
  c.auto_resource_budget = json_bool(doc["auto_resource_budget"], false);
  c.http_transport = json_str(doc["http_transport"]);
  c.enable_http2 = json_bool(doc["enable_http2"], false);
  c.use_socketio_changes = json_bool(doc["use_socketio_changes"], false);
  c.async_fast_list = json_bool(doc["async_fast_list"], false);
  c.fast_list_max_dirs = json_int(doc["fast_list_max_dirs"], 0);
  c.fast_list_max_items = json_int(doc["fast_list_max_items"], 0);
  c.stale_while_revalidate = json_bool(doc["stale_while_revalidate"], false);
  c.baidu_prefetch_streams = json_int(doc["baidu_prefetch_streams"], 4);
  c.baidu_stream_precreate_slots =
      json_int(doc["baidu_stream_precreate_slots"], 256);
  c.read_cache_download_streams =
      json_int(doc["read_cache_download_streams"], 1);
  c.read_wait_ms = json_int(doc["read_wait_ms"], 0);
  c.write_wait_ms = json_int(doc["write_wait_ms"], 0);
  c.max_http_inflight = json_int(doc["max_http_inflight"], 0);
  c.max_host_inflight = json_int(doc["max_host_inflight"], 0);
  c.link_expiration = json_str(doc["link_expiration"]);
  c.expose_onenote_files = json_bool(doc["expose_onenote_files"], false);
  c.share_url = json_str(doc["share_url"]);
  c.od_defer_commit = json_bool(doc["od_defer_commit"], false);
  c.client_cert_file = json_str(doc["client_cert_file"]);
  c.client_cert_key_file = json_str(doc["client_cert_key_file"]);
  c.service_account_dir = json_str(doc["service_account_dir"]);
  c.gcp_metadata_url = json_str(doc["gcp_metadata_url"]);
  c.use_app_data_folder = json_bool(doc["use_app_data_folder"], false);
  c.use_domain_admin_access =
      json_bool(doc["use_domain_admin_access"], false);
  c.include_labels = json_str(doc["include_labels"]);
  c.show_all_gdocs = json_bool(doc["show_all_gdocs"], false);
  c.use_generate_ids = json_bool(doc["use_generate_ids"], false);
  c.expose_lost_and_found = json_bool(doc["expose_lost_and_found"], false);
  c.download_api = json_str(doc["download_api"], "official");
  c.custom_crack_ua = json_str(doc["custom_crack_ua"]);
  c.baidu_search_lookup = json_bool(doc["baidu_search_lookup"], false);
  c.use_online_api = json_bool(doc["use_online_api"], false);
  c.api_url_address = json_str(doc["api_url_address"]);
  c.admin_socket_path = json_str(doc["admin_socket_path"]);
  c.offline_fallback = json_bool(doc["offline_fallback"], false);
  c.bwlimit_up = json_int(doc["bwlimit_up"], 0);
  c.bwlimit_down = json_int(doc["bwlimit_down"], 0);
  c.normalize_unicode_nfc = json_bool(doc["normalize_unicode_nfc"], false);
  c.case_insensitive = json_bool(doc["case_insensitive"], false);
  c.vfs_block_norm_dupes = json_bool(doc["vfs_block_norm_dupes"], false);
  c.negative_cache_ttl_sec = json_int(doc["negative_cache_ttl_sec"], 0);
  c.read_cache_fsync = json_bool(doc["read_cache_fsync"], false);
  c.read_stall_timeout_sec = json_int(doc["read_stall_timeout_sec"], 0);
  c.random_pick_sa = json_bool(doc["random_pick_sa"], false);
  c.rolling_sa = json_bool(doc["rolling_sa"], false);
  c.fast_list_flat = json_bool(doc["fast_list_flat"], false);
  c.filter_personal_vault = json_bool(doc["filter_personal_vault"], true);
  c.mv_keep_target = json_bool(doc["mv_keep_target"], false);
  c.v2_download_min_size = json_int(doc["v2_download_min_size"], 0);
  c.special_folder = json_str(doc["special_folder"]);
  c.upload_conflict_behavior =
      json_str(doc["upload_conflict_behavior"], "replace");
  c.cookie_bduss = json_str(doc["cookie_bduss"]);
  c.cookie_stoken = json_str(doc["cookie_stoken"]);
  c.enable_http3 = json_bool(doc["enable_http3"], false);
  c.vfs_used_is_size = json_bool(doc["vfs_used_is_size"], false);
  c.fast_fingerprint = json_bool(doc["fast_fingerprint"], false);
  c.crypt_password = json_str(doc["crypt_password"]);
  c.crypt_salt = json_str(doc["crypt_salt"]);
  c.crypt_filename_encryption =
      json_str(doc["crypt_filename_encryption"], "standard");
  c.crypt_format = json_str(doc["crypt_format"], "v2");
  c.large_file_read_only = json_int(doc["large_file_read_only"], 0);
  c.ignore_patterns = json_str(doc["ignore_patterns"]);
  c.disk_space_total_size = json_int(doc["disk_space_total_size"], 0);
  c.no_modtime = json_bool(doc["no_modtime"], false);
  c.network_profile = json_str(doc["network_profile"], "default");
  c.http_io_buffer_size = json_int(doc["http_io_buffer_size"], 0);
  c.http_max_host_connections =
      static_cast<uint32_t>(json_int(doc["http_max_host_connections"], 0));
  c.http_max_cached_connections =
      static_cast<uint32_t>(json_int(doc["http_max_cached_connections"], 0));
  c.curl_multi_shards =
      static_cast<uint32_t>(json_int(doc["curl_multi_shards"], 0));
  c.http_tcp_nodelay = json_bool(doc["http_tcp_nodelay"], true);
  c.http_sock_rcvbuf =
      static_cast<uint32_t>(json_int(doc["http_sock_rcvbuf"], 0));
  c.http_sock_sndbuf =
      static_cast<uint32_t>(json_int(doc["http_sock_sndbuf"], 0));
  c.bind_ips = json_str(doc["bind_ips"]);
  c.http_bulk_use_http1_explicit = doc["http_bulk_use_http1"].valid();
  c.http_bulk_use_http1 = json_bool(doc["http_bulk_use_http1"], false);
  c.enable_ktls = json_bool(doc["enable_ktls"], false);
  c.enable_zero_copy = json_bool(doc["enable_zero_copy"], true);
  c.enable_net_zerocopy_tx = json_bool(doc["enable_net_zerocopy_tx"], false);
  c.tls_session_cache = json_bool(doc["tls_session_cache"], true);
  c.hedged_read_enabled = json_bool(doc["hedged_read_enabled"], false);
  c.hedged_read_delay_ms =
      static_cast<uint64_t>(std::max<int64_t>(0, json_int(doc["hedged_read_delay_ms"], 0)));
  c.hedged_read_max_ratio = json_double(doc["hedged_read_max_ratio"], 0.05);
  c.adaptive_concurrency = json_bool(doc["adaptive_concurrency"], false);
  c.adaptive_concurrency_min = static_cast<uint32_t>(
      std::max<int64_t>(1, json_int(doc["adaptive_concurrency_min"], 2)));
  c.adaptive_concurrency_max = static_cast<uint32_t>(
      std::max<int64_t>(0, json_int(doc["adaptive_concurrency_max"], 0)));
  c.footer_prefetch_size = static_cast<uint64_t>(
      std::max<int64_t>(0, json_int(doc["footer_prefetch_size"], 0)));
  c.range_coalesce_gap_bytes = static_cast<uint64_t>(
      std::max<int64_t>(0, json_int(doc["range_coalesce_gap_bytes"], 0)));
  c.range_coalesce_window_ms = static_cast<uint64_t>(
      std::max<int64_t>(1, json_int(doc["range_coalesce_window_ms"], 5)));
  c.read_cache_compress = json_str(doc["read_cache_compress"], "off");
  c.happy_eyeballs = json_bool(doc["happy_eyeballs"], true);
  c.http3_early_data = json_bool(doc["http3_early_data"], false);
  c.slow_op_threshold_ms = static_cast<uint64_t>(
      std::max<int64_t>(0, json_int(doc["slow_op_threshold_ms"], 0)));
  c.shm_ring_socket_path = json_str(doc["shm_ring_socket_path"]);
  c.shm_ring_arena_bytes = static_cast<uint64_t>(std::max<int64_t>(
      1024LL * 1024, json_int(doc["shm_ring_arena_bytes"], 8LL * 1024 * 1024)));
  c.metadata_prefetch = json_bool(doc["metadata_prefetch"], false);
  c.meta_cache_max_bytes = static_cast<uint64_t>(
      std::max<int64_t>(0, json_int(doc["meta_cache_max_bytes"], 0)));
  c.peer_cache_listen_addr = json_str(doc["peer_cache_listen_addr"]);
  c.peer_cache_peers = json_str(doc["peer_cache_peers"]);
  c.peer_cache_timeout_ms = static_cast<uint64_t>(
      std::max<int64_t>(10, json_int(doc["peer_cache_timeout_ms"], 150)));
  c.peer_cache_secret = json_str(doc["peer_cache_secret"]);
  c.peer_cache_rdma_dev = json_str(doc["peer_cache_rdma_dev"]);
  c.peer_cache_rdma_mr_mb = static_cast<uint64_t>(
      std::clamp<int64_t>(json_int(doc["peer_cache_rdma_mr_mb"], 64), 4, 512));
  c.peer_cache_rdma_qps = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["peer_cache_rdma_qps"], 4), 1, 8));
  c.peer_cache_rdma_tos = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["peer_cache_rdma_tos"], 0), 0, 255));

  if (c.provider == Provider::kS3) {
    c.s3_endpoint = json_str(doc["s3_endpoint"], json_str(doc["endpoint"]));
    c.s3_bucket = json_str(doc["s3_bucket"], json_str(doc["bucket"]));
    c.s3_prefix = json_str(doc["s3_prefix"], json_str(doc["prefix"]));
    c.s3_prefix_url_encoded =
        json_bool(doc["s3_prefix_url_encoded"], false);
    c.s3_part_update_enabled =
        json_bool(doc["s3_part_update_enabled"], false);
    if (doc["default_uid"]) {
      int64_t du = json_int(doc["default_uid"], -1);
      if (du >= 0 && du <= static_cast<int64_t>(UINT32_MAX)) {
        c.has_default_uid = true;
        c.default_uid = static_cast<uint32_t>(du);
      }
    }
    if (doc["default_gid"]) {
      int64_t dg = json_int(doc["default_gid"], -1);
      if (dg >= 0 && dg <= static_cast<int64_t>(UINT32_MAX)) {
        c.has_default_gid = true;
        c.default_gid = static_cast<uint32_t>(dg);
      }
    }
    c.s3_region = json_str(doc["s3_region"], c.region);
    c.s3_access_key = json_str(
        doc["s3_access_key"],
        json_str(doc["access_key_id"], json_str(doc["access_key"])));
    c.s3_secret_key = json_str(
        doc["s3_secret_key"],
        json_str(doc["secret_access_key"], json_str(doc["secret_key"])));
    c.s3_session_token =
        json_str(doc["s3_session_token"], json_str(doc["session_token"]));
    c.s3_path_style = json_bool(doc["s3_path_style"], true);
    c.s3_unsigned_payload = json_bool(doc["s3_unsigned_payload"], true);
    c.s3_auto_create_bucket = json_bool(doc["s3_auto_create_bucket"], false);
    c.s3_conditional_read = json_bool(doc["s3_conditional_read"], true);
    c.s3_verify_ambiguous_complete =
        json_bool(doc["s3_verify_ambiguous_complete"], true);
    c.s3_try_native_rename = json_bool(doc["s3_try_native_rename"], false);
    c.s3_preserve_http_meta_on_replace =
        json_bool(doc["s3_preserve_http_meta_on_replace"], true);
    c.s3_credentials_file = json_str(doc["s3_credentials_file"]);
    c.s3_cred_reload_interval_sec = static_cast<uint64_t>(
        std::max<int64_t>(0, json_int(doc["s3_cred_reload_interval_sec"], 0)));
    c.s3_web_identity_token_file = json_str(doc["s3_web_identity_token_file"]);
    c.s3_role_arn = json_str(doc["s3_role_arn"]);
    c.s3_role_session_name = json_str(doc["s3_role_session_name"]);
    c.s3_sts_endpoint = json_str(doc["s3_sts_endpoint"]);
    c.s3_use_imdsv2 = json_bool(doc["s3_use_imdsv2"], false);
    c.s3_imds_endpoint = json_str(doc["s3_imds_endpoint"]);
    c.s3_imds_role_name = json_str(doc["s3_imds_role_name"]);
    c.async_meta_writeback = json_bool(doc["async_meta_writeback"], false);
    c.s3_complete_dir_cache = json_bool(doc["s3_complete_dir_cache"], false);
    c.s3_checksum_mode = json_str(doc["s3_checksum_mode"], "none");
    c.s3_conditional_create = json_bool(doc["s3_conditional_create"], false);
    c.s3_hardlink_anchor_alias =
        json_bool(doc["s3_hardlink_anchor_alias"], false);
    c.s3_sse_mode = json_str(doc["s3_sse_mode"], "none");
    c.s3_sse_kms_key_id = json_str(doc["s3_sse_kms_key_id"]);
    c.s3_sse_c_key = json_str(doc["s3_sse_c_key"]);
    c.s3_sse_c_key_file = json_str(doc["s3_sse_c_key_file"]);
    c.s3_sse_c_key_md5 = json_str(doc["s3_sse_c_key_md5"]);
    c.s3_allow_insecure_ssec_http =
        json_bool(doc["s3_allow_insecure_ssec_http"], false);
    c.s3_storage_class = json_str(doc["s3_storage_class"]);
    c.s3_reject_versioned_bucket =
        json_bool(doc["s3_reject_versioned_bucket"], false);
    c.s3_symlink_mode = to_lower_ascii(json_str(doc["s3_symlink_mode"], "compat"));
    if (c.s3_symlink_mode != "compat" && c.s3_symlink_mode != "native") {
      c.s3_symlink_mode = "compat";
    }
    c.s3_fast_fail_sec = static_cast<uint64_t>(
        std::max<int64_t>(0, json_int(doc["s3_fast_fail_sec"], 0)));
  }
  c.peer_cache_bypass_slow_ms = static_cast<uint64_t>(std::max<int64_t>(
      5, json_int(doc["peer_cache_bypass_slow_ms"], 80)));
  c.prefetch_otmpfile_spill = json_bool(doc["prefetch_otmpfile_spill"], false);
  c.persist_node_state_path = json_str(doc["persist_node_state_path"]);
  c.tiered_cache_enabled = json_bool(doc["tiered_cache_enabled"], false);
  c.tiered_cache_chain = json_str(doc["tiered_cache_chain"], "auto");
  c.tiered_cache_block_size = static_cast<uint64_t>(std::clamp<int64_t>(
      json_int(doc["tiered_cache_block_size"],
               static_cast<int64_t>(c.read_cache_block_size)),
      4096, 4 * 1024 * 1024));
  c.shm_cache_enabled = json_bool(doc["shm_cache_enabled"], false);
  c.shm_cache_dir = json_str(doc["shm_cache_dir"], "/dev/shm/ossfs2_shm");
  c.shm_cache_name = json_str(doc["shm_cache_name"]);
  c.shm_cache_max_bytes = static_cast<uint64_t>(std::max<int64_t>(
      4096 * 4, json_int(doc["shm_cache_max_bytes"], 256LL * 1024 * 1024)));
  c.shm_cache_segment_bytes = static_cast<uint64_t>(std::max<int64_t>(
      4096, json_int(doc["shm_cache_segment_bytes"], 64LL * 1024 * 1024)));
  c.shm_cache_slab_bytes = static_cast<uint64_t>(std::clamp<int64_t>(
      json_int(doc["shm_cache_slab_bytes"], 4LL * 1024 * 1024),
      16 * 1024, 64 * 1024 * 1024));
  c.shm_cache_shards = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["shm_cache_shards"], 8), 1, 64));
  c.shm_cache_backend =
      to_lower_ascii(json_str(doc["shm_cache_backend"], "posix_shm"));
  if (c.shm_cache_backend != "posix_shm" && c.shm_cache_backend != "dram") {
    c.shm_cache_backend = "posix_shm";
  }
  c.shm_cache_evict_policy =
      to_lower_ascii(json_str(doc["shm_cache_evict_policy"], "2q"));
  if (c.shm_cache_evict_policy != "lru" && c.shm_cache_evict_policy != "fifo" &&
      c.shm_cache_evict_policy != "2q") {
    c.shm_cache_evict_policy = "2q";
  }
  c.shm_cache_reattach = json_bool(doc["shm_cache_reattach"], true);
  c.shm_cache_read_only = json_bool(doc["shm_cache_read_only"], false);
  c.shm_cache_reattach_wait_ms = static_cast<uint64_t>(
      std::max<int64_t>(0, json_int(doc["shm_cache_reattach_wait_ms"], 0)));
  c.shm_cache_crc32c = json_bool(doc["shm_cache_crc32c"], true);
  c.shm_cache_hugepages = json_bool(doc["shm_cache_hugepages"], false);
  c.shm_cache_mlock = json_bool(doc["shm_cache_mlock"], false);
  c.shm_cache_async_mlock = json_bool(doc["shm_cache_async_mlock"], true);
  c.shm_cache_async_page_scanner =
      json_bool(doc["shm_cache_async_page_scanner"], true);
  c.shm_cache_ttl_sec = static_cast<uint32_t>(
      std::max<int64_t>(0, json_int(doc["shm_cache_ttl_sec"], 0)));
  c.shm_cache_idle_ttl_sec = static_cast<uint32_t>(
      std::max<int64_t>(0, json_int(doc["shm_cache_idle_ttl_sec"], 0)));
  c.shm_cache_scope_quota_bytes = static_cast<uint64_t>(
      std::max<int64_t>(0, json_int(doc["shm_cache_scope_quota_bytes"], 0)));
  c.shm_cache_min_free_bytes = static_cast<uint64_t>(std::max<int64_t>(
      0, json_int(doc["shm_cache_min_free_bytes"], 32LL * 1024 * 1024)));
  c.shm_cgroup_auto_shrink = json_bool(doc["shm_cgroup_auto_shrink"], false);
  c.shm_cgroup_high_watermark_pct = static_cast<uint32_t>(std::clamp<int64_t>(
      json_int(doc["shm_cgroup_high_watermark_pct"], 85), 50, 99));
  c.shm_cache_demote_to_ssd = json_bool(doc["shm_cache_demote_to_ssd"], false);
  c.ssd_cache_crc32c = json_bool(doc["ssd_cache_crc32c"], true);
  c.ssd_cache_engine =
      to_lower_ascii(json_str(doc["ssd_cache_engine"], "sparse_file"));
  c.ssd_io_engine = to_lower_ascii(json_str(doc["ssd_io_engine"], "posix"));
  c.ssd_device_path = json_str(doc["ssd_device_path"]);
  c.ssd_io_depth = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["ssd_io_depth"], 64), 1, 1024));
  c.ssd_io_queues = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["ssd_io_queues"], 4), 1, 64));
  c.ssd_io_uring_sqpoll = json_bool(doc["ssd_io_uring_sqpoll"], false);
  c.ssd_io_uring_iopoll = json_bool(doc["ssd_io_uring_iopoll"], false);
  c.ssd_spdk_poll_mode =
      to_lower_ascii(json_str(doc["ssd_spdk_poll_mode"], "hybrid"));
  c.ssd_spdk_reactors = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["ssd_spdk_reactors"], 1), 1, 8));
  c.ssd_spdk_mem_mb = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["ssd_spdk_mem_mb"], 512), 64, 65536));
  c.ssd_spdk_io_timeout_ms = static_cast<uint64_t>(
      std::max<int64_t>(0, json_int(doc["ssd_spdk_io_timeout_ms"], 5000)));
  c.ssd_spdk_enable_wrr = json_bool(doc["ssd_spdk_enable_wrr"], false);
  c.ssd_admission_policy =
      to_lower_ascii(json_str(doc["ssd_admission_policy"], "always"));
  c.ssd_watermark_l1_pct = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["ssd_watermark_l1_pct"], 75), 10, 95));
  c.ssd_watermark_l2_pct = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["ssd_watermark_l2_pct"], 90), 20, 99));
  c.ssd_qos_fg_read_mbps = static_cast<uint64_t>(
      std::max<int64_t>(0, json_int(doc["ssd_qos_fg_read_mbps"], 0)));
  c.ssd_qos_bg_write_mbps = static_cast<uint64_t>(
      std::max<int64_t>(0, json_int(doc["ssd_qos_bg_write_mbps"], 0)));
  c.ssd_enable_discard = json_bool(doc["ssd_enable_discard"], false);
  c.p2p_enabled = json_bool(doc["p2p_enabled"], false);
  c.root_fs_enabled = json_bool(doc["root_fs_enabled"], false);
  c.p2p_listen_addr = json_str(doc["p2p_listen_addr"]);
  c.p2p_advertise_addr = json_str(doc["p2p_advertise_addr"]);
  c.p2p_root_addrs = json_str(doc["p2p_root_addrs"]);
  c.p2p_root_discovery_dns = json_str(doc["p2p_root_discovery_dns"]);
  c.p2p_root_discovery_interval_sec = static_cast<uint32_t>(std::max<int64_t>(
      1, json_int(doc["p2p_root_discovery_interval_sec"], 15)));
  c.p2p_root_backup_file = json_str(doc["p2p_root_backup_file"]);
  c.p2p_root_prefix_groups = json_str(doc["p2p_root_prefix_groups"]);
  c.p2p_domain = json_str(doc["p2p_domain"]);
  c.p2p_auth_secret = json_str(doc["p2p_auth_secret"]);
  c.p2p_auth_require_hmac = json_bool(doc["p2p_auth_require_hmac"], false);
  c.p2p_tls_enabled = json_bool(doc["p2p_tls_enabled"], false);
  c.p2p_tls_cert = json_str(doc["p2p_tls_cert"]);
  c.p2p_tls_key = json_str(doc["p2p_tls_key"]);
  c.p2p_tls_ca = json_str(doc["p2p_tls_ca"]);
  c.p2p_tls_require_client_cert =
      json_bool(doc["p2p_tls_require_client_cert"], false);
  c.p2p_tls_insecure_skip_verify =
      json_bool(doc["p2p_tls_insecure_skip_verify"], false);
  c.p2p_wire_compress = json_str(doc["p2p_wire_compress"], "auto");
  c.p2p_timeout_ms = static_cast<uint64_t>(
      std::max<int64_t>(20, json_int(doc["p2p_timeout_ms"], 500)));
  c.p2p_peer_soft_timeout_ms = static_cast<uint64_t>(
      std::max<int64_t>(20, json_int(doc["p2p_peer_soft_timeout_ms"], 400)));
  c.p2p_peer_hedge_delay_ms = static_cast<uint64_t>(
      std::max<int64_t>(0, json_int(doc["p2p_peer_hedge_delay_ms"], 120)));
  c.p2p_peer_slow_consecutive_eject = static_cast<uint32_t>(std::clamp<int64_t>(
      json_int(doc["p2p_peer_slow_consecutive_eject"], 3), 1, 32));
  c.p2p_root_stripe_bytes = static_cast<uint64_t>(std::max<int64_t>(
      0, json_int(doc["p2p_root_stripe_bytes"],
                  static_cast<int64_t>(256ULL * 1024 * 1024))));
  c.p2p_ttl = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["p2p_ttl"], 8), 1, 32));
  c.p2p_max_redirects = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["p2p_max_redirects"], 8), 1, 32));
  c.p2p_blacklist_ttl_sec = static_cast<uint64_t>(
      std::max<int64_t>(1, json_int(doc["p2p_blacklist_ttl_sec"], 15)));
  c.p2p_bypass_slow_ms = static_cast<uint64_t>(
      std::max<int64_t>(10, json_int(doc["p2p_bypass_slow_ms"], 150)));
  c.p2p_agent_max_children = static_cast<uint32_t>(std::clamp<int64_t>(
      json_int(doc["p2p_agent_max_children"], 16), 1, 256));
  c.p2p_fallback_to_remote = json_bool(doc["p2p_fallback_to_remote"], true);
  c.p2p_rdma_dev = json_str(doc["p2p_rdma_dev"]);
  c.p2p_rdma_mr_mb = static_cast<uint64_t>(
      std::clamp<int64_t>(json_int(doc["p2p_rdma_mr_mb"], 16), 4, 256));
  c.p2p_rdma_tos = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["p2p_rdma_tos"], 0), 0, 255));
  c.p2p_rdma_qps = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["p2p_rdma_qps"], 8), 1, 32));
  c.p2p_rdma_gid_idx = static_cast<int32_t>(
      std::clamp<int64_t>(json_int(doc["p2p_rdma_gid_idx"], -1), -1, 63));
  c.ssd_async_writeback = json_bool(doc["ssd_async_writeback"], true);
  c.ssd_admit_min_hits = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["ssd_admit_min_hits"], 1), 1, 4));
  c.ssd_backpressure_high_watermark_pct = static_cast<uint32_t>(
      std::clamp<int64_t>(
          json_int(doc["ssd_backpressure_high_watermark_pct"], 75), 10, 100));
  c.tiered_cache_adaptive_batch_prefetch =
      json_bool(doc["tiered_cache_adaptive_batch_prefetch"], true);
  c.p2p_heartbeat_interval_sec = static_cast<uint32_t>(
      std::max<int64_t>(0, json_int(doc["p2p_heartbeat_interval_sec"], 0)));
  c.p2p_async_root_invalidate =
      json_bool(doc["p2p_async_root_invalidate"], true);
  c.tiered_cache_parallel_fetch = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["tiered_cache_parallel_fetch"], 4), 1, 32));
  c.tiered_cache_prefetch_ahead = static_cast<uint32_t>(
      std::clamp<int64_t>(json_int(doc["tiered_cache_prefetch_ahead"], 0), 0, 16));
  c.crypt_envelope_cleanup_only =
      json_bool(doc["crypt_envelope_cleanup_only"], false);
  c.access_point_allowed_cidrs = json_str(doc["access_point_allowed_cidrs"]);
  c.access_point_root_squash =
      json_bool(doc["access_point_root_squash"], false);
  c.access_point_all_squash = json_bool(doc["access_point_all_squash"], false);
  c.access_point_anon_uid = static_cast<uint32_t>(std::clamp<int64_t>(
      json_int(doc["access_point_anon_uid"], 65534), 0, UINT32_MAX));
  c.access_point_anon_gid = static_cast<uint32_t>(std::clamp<int64_t>(
      json_int(doc["access_point_anon_gid"], 65534), 0, UINT32_MAX));
  c.access_point_readonly = json_bool(doc["access_point_readonly"], false);

  int r = c.finalize(error);
  if (r < 0) return r;
  *cfg = std::move(c);
  return 0;
}

int load_cloud_drive_config(const std::string &path, CloudDriveConfig *cfg,
                            std::string *error) {
  struct stat st {};
  if (::stat(path.c_str(), &st) == 0 && (st.st_mode & (S_IRWXG | S_IRWXO))) {
    LOG_WARN("cloud drive config ` is accessible by group/others and holds OAuth secrets, chmod 600 is recommended",
             path);
  }
  std::string text;
  int rr = CredentialsParser::read_file_safe(path, &text, error, kMaxConfigSize);
  if (rr < 0) {
    return rr;
  }
  return parse_cloud_drive_config(text, cfg, error);
}

OAuthTokenManager::OAuthTokenManager(const CloudDriveConfig &cfg,
                                     std::string config_path)
    : cfg_(cfg),
      config_path_(std::move(config_path)),
      refresh_token_(cfg.refresh_token) {
  if (!cfg.access_token.empty()) {
    if (cfg.access_token_expiry > time(nullptr) + kExpiryMarginSec) {
      access_token_ = cfg.access_token;
      expires_at_ = cfg.access_token_expiry;
      generation_ = 1;
    } else if (cfg.provider == Provider::kBaidu && cfg.refresh_token.empty() &&
               !cfg.use_online_api) {
      // Access-token-only mode (no refresh_token): treat supplied token as
      // active until rejected by server.
      access_token_ = cfg.access_token;
      expires_at_ = time(nullptr) + 365 * 86400;
      generation_ = 1;
    }
  }
  if (cfg_.provider == Provider::kOneDrive &&
      cfg_.auth_mode == "client_credentials" &&
      !cfg_.client_cert_file.empty() && !cfg_.client_cert_key_file.empty()) {
    std::string err;
    if (read_small_file(cfg_.client_cert_file, &azure_cert_pem_, &err) &&
        read_small_file(cfg_.client_cert_key_file, &azure_key_pem_, &err)) {
      use_azure_cert_ = true;
    } else {
      LOG_ERROR("failed to load Azure AD client cert/key: `", err);
    }
  }
  if (cfg_.provider == Provider::kGoogleDrive) {
    std::string err;
    if (!cfg_.service_account_credentials.empty()) {
      ServiceAccountCred cred;
      if (parse_service_account_json(
              cfg_.service_account_credentials, "service_account_credentials",
              &cred.client_email, &cred.private_key_pem, &cred.private_key_id,
              &cred.token_uri, &err)) {
        sa_pool_.push_back(std::move(cred));
        use_service_account_ = true;
      } else {
        LOG_ERROR("failed to parse inline service_account_credentials: `", err);
      }
    } else if (!cfg_.service_account_file.empty()) {
      ServiceAccountCred cred;
      if (load_service_account_fields(cfg_.service_account_file,
                                      &cred.client_email, &cred.private_key_pem,
                                      &cred.private_key_id, &cred.token_uri,
                                      &err)) {
        sa_pool_.push_back(std::move(cred));
        use_service_account_ = true;
      } else {
        LOG_ERROR("failed to load service account key `: `",
                  cfg_.service_account_file, err);
      }
    } else if (!cfg_.service_account_dir.empty()) {
      std::vector<std::string> sa_files;
      if (list_service_account_dir_files(cfg_.service_account_dir, &sa_files,
                                         &err)) {
        for (const auto &p : sa_files) {
          ServiceAccountCred cred;
          std::string ferr;
          if (load_service_account_fields(p, &cred.client_email,
                                          &cred.private_key_pem,
                                          &cred.private_key_id, &cred.token_uri,
                                          &ferr)) {
            sa_pool_.push_back(std::move(cred));
          } else {
            LOG_WARN("skipping invalid SA json ` in service_account_dir: `", p,
                     ferr);
          }
        }
        if (!sa_pool_.empty()) {
          use_service_account_ = true;
          if (cfg_.random_pick_sa && sa_pool_.size() > 1) {
            uint64_t seed =
                static_cast<uint64_t>(
                    std::chrono::steady_clock::now().time_since_epoch().count()) ^
                (static_cast<uint64_t>(::getpid()) << 16);
            sa_pool_index_ = static_cast<size_t>(seed % sa_pool_.size());
          }
          LOG_INFO("loaded ` service account keys from ` (initial index=`)",
                   sa_pool_.size(), cfg_.service_account_dir, sa_pool_index_);
        }
      } else {
        LOG_ERROR("failed to scan service_account_dir `: `",
                  cfg_.service_account_dir, err);
      }
    } else if (cfg_.env_auth && cfg_.refresh_token.empty()) {
      if (!cfg_.gcp_metadata_url.empty()) {
        use_gcp_metadata_ = true;
      } else {
        std::string adc_body, adc_path;
        if (read_google_adc_json(&adc_body, &adc_path, &err)) {
          auto adc_doc = parse_json(adc_body);
          std::string adc_type =
              adc_doc ? to_lower_ascii(json_str(adc_doc["type"])) : "";
          if (adc_type == "impersonated_service_account") {
            adc_raw_json_ = std::move(adc_body);
            use_impersonated_adc_ = true;
          } else if (adc_type == "external_account") {
            adc_raw_json_ = std::move(adc_body);
            use_external_account_adc_ = true;
          } else {
            ServiceAccountCred cred;
            if (parse_service_account_json(
                    adc_body, "env_auth ADC", &cred.client_email,
                    &cred.private_key_pem, &cred.private_key_id,
                    &cred.token_uri, &err)) {
              sa_pool_.push_back(std::move(cred));
              use_service_account_ = true;
            }
          }
        } else {
          // Fall back to GCP Compute Engine Metadata Server.
          use_gcp_metadata_ = true;
        }
      }
    }
  }
}

bool OAuthTokenManager::rotate_service_account(uint64_t expected_generation) {
  std::lock_guard<std::mutex> l(mu_);
  if (!use_service_account_ || sa_pool_.size() <= 1) return false;
  if (expected_generation != 0 && expected_generation != generation_) {
    // Another caller already rotated or refreshed to a newer generation.
    return true;
  }
  const time_t now = time(nullptr);
  if (sa_pool_index_ < sa_pool_.size()) {
    auto &cur_sa = sa_pool_[sa_pool_index_];
    if (!access_token_.empty() && now + kExpiryMarginSec < expires_at_) {
      cur_sa.cached_token = access_token_;
      cur_sa.cached_expires_at = expires_at_;
    }
    cur_sa.cooldown_until = now + 60;
  }
  // Prefer a non-cooldown SA slot; fall back to next slot if all are cooling.
  size_t next_idx = (sa_pool_index_ + 1) % sa_pool_.size();
  for (size_t step = 1; step < sa_pool_.size(); step++) {
    size_t cand = (sa_pool_index_ + step) % sa_pool_.size();
    if (sa_pool_[cand].cooldown_until <= now) {
      next_idx = cand;
      break;
    }
  }
  sa_pool_index_ = next_idx;
  sa_rotation_epoch_++;
  generation_++;
  const auto &next_sa = sa_pool_[sa_pool_index_];
  if (!next_sa.cached_token.empty() &&
      now + kExpiryMarginSec < next_sa.cached_expires_at) {
    access_token_ = next_sa.cached_token;
    expires_at_ = next_sa.cached_expires_at;
  } else {
    access_token_.clear();
    expires_at_ = 0;
  }
  last_error_ = 0;
  LOG_INFO("rotated Google Drive service account pool to index `/` (`)",
           sa_pool_index_ + 1, sa_pool_.size(), next_sa.client_email);
  return true;
}

int OAuthTokenManager::get_access_token(IHttpTransport *transport,
                                        std::string *token,
                                        uint64_t *generation,
                                        bool force_refresh,
                                        uint64_t rejected_generation) {
  if (cfg_.provider == Provider::kS3) {
    if (token) token->clear();
    if (generation) *generation = 1;
    return 0;
  }
  constexpr uint64_t kPollUs = 10 * 1000;
  constexpr uint64_t kMaxWaitUs = 120ULL * 1000 * 1000;

  for (int sa_retry = 0; sa_retry < 4; sa_retry++) {
    std::string refresh_token;
    std::string prev_access_token;
    bool rejected_by_caller = false;
    uint64_t start_sa_epoch = 0;
    for (uint64_t waited = 0;; waited += kPollUs) {
      {
        std::unique_lock<std::mutex> l(mu_);
        time_t now = time(nullptr);
        if (use_service_account_ && cfg_.rolling_sa && sa_pool_.size() > 1 &&
            !force_refresh && !refreshing_) {
          // Proactively distribute load across non-cooldown SAs, reusing their
          // per-SA cached tokens without re-signing when already warm.
          size_t next_idx = sa_pool_index_;
          for (size_t step = 1; step < sa_pool_.size(); step++) {
            size_t cand = (sa_pool_index_ + step) % sa_pool_.size();
            if (sa_pool_[cand].cooldown_until <= now) {
              next_idx = cand;
              break;
            }
          }
          if (next_idx != sa_pool_index_) {
            if (!access_token_.empty() && now + kExpiryMarginSec < expires_at_ &&
                sa_pool_index_ < sa_pool_.size()) {
              sa_pool_[sa_pool_index_].cached_token = access_token_;
              sa_pool_[sa_pool_index_].cached_expires_at = expires_at_;
            }
            sa_pool_index_ = next_idx;
            const auto &sa = sa_pool_[sa_pool_index_];
            if (!sa.cached_token.empty() &&
                now + kExpiryMarginSec < sa.cached_expires_at) {
              access_token_ = sa.cached_token;
              expires_at_ = sa.cached_expires_at;
            } else {
              access_token_.clear();
              expires_at_ = 0;
            }
            generation_++;
          }
        }
        bool valid =
            !access_token_.empty() && now + kExpiryMarginSec < expires_at_;
        bool rejected = force_refresh && generation_ == rejected_generation;
        if (valid && !rejected) {
          *token = access_token_;
          *generation = generation_;
          bool retry_persist =
              pending_persist_ && !refreshing_ && !config_path_.empty() &&
              !(use_service_account_ || cfg_.env_auth ||
                cfg_.auth_mode == "client_credentials");
          std::string p_refresh, p_access;
          time_t p_expiry = 0;
          if (retry_persist) {
            p_refresh = refresh_token_;
            p_access = access_token_;
            p_expiry = expires_at_;
          }
          l.unlock();
          if (retry_persist) {
            std::string lock_path = config_path_ + ".lock";
            int lfd = ::open(lock_path.c_str(),
                             O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (lfd >= 0) {
              if (::flock(lfd, LOCK_EX | LOCK_NB) == 0) {
                bool ok = persist_tokens(p_refresh, p_access, p_expiry);
                ::flock(lfd, LOCK_UN);
                if (ok) {
                  std::lock_guard<std::mutex> pl(mu_);
                  if (access_token_ == p_access &&
                      refresh_token_ == p_refresh) {
                    pending_persist_ = false;
                  }
                }
              }
              ::close(lfd);
            }
          }
          return 0;
        }
        if (!refreshing_) {
          if (last_error_ != 0 && now - last_failure_ < kFailureBackoffSec) {
            return last_error_;
          }
          refreshing_ = true;
          refresh_token = refresh_token_;
          prev_access_token = access_token_;
          rejected_by_caller = rejected;
          start_sa_epoch = sa_rotation_epoch_;
          refreshing_sa_index_ = sa_pool_index_;
          break;
        }
      }
      if (waited >= kMaxWaitUs) return -ETIMEDOUT;
      sleep_us(kPollUs);
    }

    // This caller owns the in-process refresh; no mu_ is held during I/O.
    const bool stateless_auth =
        use_service_account_ || cfg_.env_auth ||
        cfg_.auth_mode == "client_credentials";
    uint64_t lock_wait_us = 30ULL * 1000 * 1000;
    {
      std::lock_guard<std::mutex> l(mu_);
      lock_wait_us = lock_wait_timeout_us_;
    }

    // Cross-process flock on <config_path>.lock serializes refresh-token
    // rotation (critical for Baidu single-use rotating refresh tokens) without
    // blocking the Photon vCPU. Never fall through to a lockless refresh on
    // lock contention timeout or symlink attacks.
    int flock_fd = -1;
    bool lock_contention_timeout = false;
    int lock_fatal_err = 0;
    if (!stateless_auth && !config_path_.empty()) {
      std::string lock_path = config_path_ + ".lock";
      int fd = ::open(lock_path.c_str(),
                      O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
      if (fd >= 0) {
        (void)::fchmod(fd, 0600);
        bool locked = false;
        int last_flock_err = 0;
        uint64_t w = 0;
        while (true) {
          if (::flock(fd, LOCK_EX | LOCK_NB) == 0) {
            locked = true;
            break;
          }
          last_flock_err = errno;
          if (last_flock_err != EWOULDBLOCK && last_flock_err != EAGAIN &&
              last_flock_err != EINTR) {
            break;
          }
          if (w >= lock_wait_us) break;
          uint64_t step = std::min<uint64_t>(kPollUs, lock_wait_us - w);
          sleep_us(step);
          w += step;
        }
        if (locked) {
          flock_fd = fd;
        } else {
          ::close(fd);
          if (last_flock_err == EWOULDBLOCK || last_flock_err == EAGAIN ||
              last_flock_err == EINTR) {
            lock_contention_timeout = true;
          } else if (last_flock_err == ENOSYS || last_flock_err == ENOLCK ||
                     last_flock_err == EOPNOTSUPP) {
            bool warn = false;
            {
              std::lock_guard<std::mutex> l(mu_);
              if (!warned_ro_lock_) {
                warned_ro_lock_ = true;
                warn = true;
              }
            }
            if (warn) {
              LOG_WARN("filesystem for ` does not support flock (errno `); proceeding without cross-process refresh lock",
                       lock_path, last_flock_err);
            }
          } else {
            lock_fatal_err = -(last_flock_err ? last_flock_err : EIO);
          }
        }
      } else {
        int e = errno;
        if (e == ELOOP) {
          LOG_ERROR("refusing to follow symlink for OAuth refresh lock `",
                    lock_path);
          lock_fatal_err = -ELOOP;
        } else if (e == EROFS || e == EACCES || e == EPERM || e == ENOENT) {
          bool warn = false;
          {
            std::lock_guard<std::mutex> l(mu_);
            if (!warned_ro_lock_) {
              warned_ro_lock_ = true;
              warn = true;
            }
          }
          if (warn) {
            LOG_WARN("cannot open OAuth refresh lock ` (errno `); continuing assuming read-only config location",
                     lock_path, e);
          }
        } else {
          lock_fatal_err = -e;
        }
      }
    }
    struct FlockGuard {
      int fd;
      ~FlockGuard() {
        if (fd >= 0) {
          ::flock(fd, LOCK_UN);
          ::close(fd);
        }
      }
    } flock_guard{flock_fd};

    std::string new_access, new_refresh;
    time_t new_expiry = 0;
    int r = 0;
    bool adopted_from_disk = false;
    bool persist_ok = true;

    // Under the cross-process lock (or once after lock-contention timeout),
    // re-read config_path_ in case another process already rotated the
    // refresh_token and persisted a fresh access_token.
    if (lock_fatal_err == 0 && (flock_fd >= 0 || lock_contention_timeout)) {
      CloudDriveConfig disk_cfg;
      std::string load_err;
      if (load_cloud_drive_config(config_path_, &disk_cfg, &load_err) == 0) {
        time_t now = time(nullptr);
        bool disk_valid =
            !disk_cfg.access_token.empty() &&
            now + kExpiryMarginSec < disk_cfg.access_token_expiry &&
            (!rejected_by_caller || disk_cfg.access_token != prev_access_token);
        if (disk_valid) {
          new_access = disk_cfg.access_token;
          new_expiry = disk_cfg.access_token_expiry;
          if (!disk_cfg.refresh_token.empty()) {
            new_refresh = disk_cfg.refresh_token;
          }
          adopted_from_disk = true;
        } else if (flock_fd >= 0 && !disk_cfg.refresh_token.empty() &&
                   disk_cfg.refresh_token != refresh_token) {
          refresh_token = disk_cfg.refresh_token;
        }
      }
    }

    if (lock_fatal_err != 0) {
      std::lock_guard<std::mutex> l(mu_);
      refreshing_ = false;
      return lock_fatal_err;
    }
    if (lock_contention_timeout && !adopted_from_disk) {
      LOG_WARN("timed out waiting for OAuth refresh lock `.lock; refusing lockless refresh to protect rotating refresh_token",
               config_path_);
      std::lock_guard<std::mutex> l(mu_);
      refreshing_ = false;
      return -EAGAIN;
    }

    if (!adopted_from_disk) {
      r = refresh(transport, refresh_token, &new_access, &new_expiry,
                  &new_refresh);
      if (r == 0 && !stateless_auth) {
        const std::string &effective_refresh =
            new_refresh.empty() ? refresh_token : new_refresh;
        persist_ok = persist_tokens(effective_refresh, new_access, new_expiry);
        if (!persist_ok && !new_refresh.empty() &&
            new_refresh != refresh_token) {
          LOG_ERROR("rotated refresh_token could not be persisted to `; keeping in memory and will retry persistence on subsequent requests",
                    config_path_);
        }
      }
    }

    std::lock_guard<std::mutex> l(mu_);
    refreshing_ = false;
    if (sa_rotation_epoch_ != start_sa_epoch) {
      // Service account rotated while our refresh was in flight; discard the
      // stale SA's token and loop to fetch for the newly selected SA.
      continue;
    }
    if (r < 0) {
      last_error_ = r;
      last_failure_ = time(nullptr);
      return r;
    }
    last_error_ = 0;
    access_token_ = std::move(new_access);
    expires_at_ = new_expiry;
    if (!stateless_auth && !config_path_.empty()) {
      pending_persist_ = !persist_ok;
    }
    if (use_service_account_ && refreshing_sa_index_ < sa_pool_.size()) {
      sa_pool_[refreshing_sa_index_].cached_token = access_token_;
      sa_pool_[refreshing_sa_index_].cached_expires_at = expires_at_;
    }
    if (!new_refresh.empty()) refresh_token_ = std::move(new_refresh);
    generation_++;
    *token = access_token_;
    *generation = generation_;
    return 0;
  }
  return -EAGAIN;
}

int OAuthTokenManager::build_service_account_jwt(std::string *assertion_out) {
  ServiceAccountCred cred;
  {
    std::lock_guard<std::mutex> l(mu_);
    if (sa_pool_.empty()) {
      LOG_ERROR("service account credentials not loaded from `",
                cfg_.service_account_file);
      return -EACCES;
    }
    cred = sa_pool_[refreshing_sa_index_ % sa_pool_.size()];
  }
  if (cred.client_email.empty() || cred.private_key_pem.empty()) {
    LOG_ERROR("service account credentials incomplete");
    return -EACCES;
  }

  std::string header = "{\"alg\":\"RS256\",\"typ\":\"JWT\"";
  if (!cred.private_key_id.empty()) {
    header += ",\"kid\":\"" + json_escape(cred.private_key_id) + "\"";
  }
  header += "}";

  time_t now = time(nullptr);
  std::string scope = cfg_.scope.empty()
                          ? std::string(kGoogleDefaultScope)
                          : expand_google_scope_list(cfg_.scope);
  std::string aud = cred.token_uri.empty() ? cfg_.token_url : cred.token_uri;
  std::string claims = "{\"iss\":\"" + json_escape(cred.client_email) +
                       "\",\"scope\":\"" + json_escape(scope) +
                       "\",\"aud\":\"" + json_escape(aud) +
                       "\",\"exp\":" + std::to_string(now + 3600) +
                       ",\"iat\":" + std::to_string(now);
  if (!cfg_.impersonate.empty()) {
    claims += ",\"sub\":\"" + json_escape(cfg_.impersonate) + "\"";
  }
  claims += "}";

  if (!sign_rs256_jwt(header, claims, cred.private_key_pem, assertion_out)) {
    LOG_ERROR("RS256 JWT signing failed for service account `",
              cred.client_email);
    return -EIO;
  }
  return 0;
}

int OAuthTokenManager::build_azure_cert_jwt(std::string *assertion_out) {
  if (azure_cert_pem_.empty() || azure_key_pem_.empty()) {
    return -EACCES;
  }
  std::string x5t, x5t_s256;
  if (!compute_x509_thumbprints(azure_cert_pem_, &x5t, &x5t_s256)) {
    LOG_ERROR("failed to compute X.509 thumbprint from `",
              cfg_.client_cert_file);
    return -EINVAL;
  }
  std::string header = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"x5t\":\"" +
                       json_escape(x5t) + "\",\"x5t#S256\":\"" +
                       json_escape(x5t_s256) + "\"}";
  time_t now = time(nullptr);
  static std::atomic<uint64_t> jti_seq{1};
  std::string jti = std::to_string(now) + "-" + std::to_string(getpid()) + "-" +
                    std::to_string(jti_seq.fetch_add(1, std::memory_order_relaxed));
  std::string claims = "{\"aud\":\"" + json_escape(cfg_.token_url) +
                       "\",\"iss\":\"" + json_escape(cfg_.client_id) +
                       "\",\"sub\":\"" + json_escape(cfg_.client_id) +
                       "\",\"jti\":\"" + json_escape(jti) +
                       "\",\"nbf\":" + std::to_string(now - 30) +
                       ",\"exp\":" + std::to_string(now + 600) + "}";
  if (!sign_rs256_jwt(header, claims, azure_key_pem_, assertion_out)) {
    LOG_ERROR("RS256 Azure AD client_assertion signing failed for `",
              cfg_.client_cert_key_file);
    return -EIO;
  }
  return 0;
}

namespace {

std::string format_iam_scope_json_array(std::string_view space_delimited) {
  std::string out = "[";
  bool first = true;
  size_t pos = 0;
  while (pos < space_delimited.size()) {
    while (pos < space_delimited.size() &&
           (space_delimited[pos] == ' ' || space_delimited[pos] == '\t' ||
            space_delimited[pos] == ',')) {
      pos++;
    }
    size_t end = pos;
    while (end < space_delimited.size() && space_delimited[end] != ' ' &&
           space_delimited[end] != '\t' && space_delimited[end] != ',') {
      end++;
    }
    if (end > pos) {
      if (!first) out += ',';
      first = false;
      out += '"' + json_escape(space_delimited.substr(pos, end - pos)) + '"';
    }
    pos = end;
  }
  out += "]";
  return out;
}

int send_token_http_with_retry(IHttpTransport *transport, HttpRequest &req,
                               HttpResponse *resp) {
  for (int attempt = 0; attempt < 3; attempt++) {
    resp->clear();
    int r = transport->send(req, *resp);
    if (r == 0 && (resp->ok() || (resp->status != 429 && resp->status < 500))) {
      return 0;
    }
    if (attempt + 1 < 3) {
      sleep_us((attempt + 1) * 500ULL * 1000);
    } else if (r < 0) {
      return r;
    }
  }
  return 0;
}

}  // namespace

int OAuthTokenManager::refresh_gcp_metadata(IHttpTransport *transport,
                                            std::string *access_token,
                                            time_t *expires_at) {
  HttpRequest req;
  req.method = HttpMethod::kGet;
  req.url = cfg_.gcp_metadata_url.empty() ? std::string(kGcpMetadataTokenUrl)
                                          : cfg_.gcp_metadata_url;
  req.authenticated = false;
  req.add_header("Metadata-Flavor", "Google");
  req.add_header("Accept", "application/json");
  HttpResponse resp;
  int r = send_token_http_with_retry(transport, req, &resp);
  if (r < 0) return r;
  if (!resp.ok()) {
    LOG_ERROR("GCP metadata token request failed: HTTP `", resp.status);
    return resp.status == 401 || resp.status == 403
               ? -EACCES
               : http_status_to_errno(resp.status);
  }
  auto doc = parse_json(resp.body);
  std::string at = doc ? json_str(doc["access_token"]) : "";
  if (at.empty()) return -EPROTO;
  int64_t exp_in = json_int(doc["expires_in"], 3600);
  if (exp_in <= 0) exp_in = 3600;
  *access_token = std::move(at);
  *expires_at = time(nullptr) + exp_in;
  return 0;
}

int OAuthTokenManager::refresh_impersonated_adc(IHttpTransport *transport,
                                                std::string *access_token,
                                                time_t *expires_at) {
  auto doc = parse_json(adc_raw_json_);
  if (!doc) return -EINVAL;
  std::string imp_url = json_str(doc["service_account_impersonation_url"]);
  auto src = doc["source_credentials"];
  if (imp_url.empty() || !src) return -EINVAL;

  // Step 1: get source access token from embedded authorized_user or SA.
  std::string src_token;
  std::string src_type = to_lower_ascii(json_str(src["type"]));
  HttpRequest sreq;
  sreq.method = HttpMethod::kPost;
  sreq.url = json_str(src["token_uri"], cfg_.token_url);
  sreq.authenticated = false;
  sreq.add_header("Content-Type", "application/x-www-form-urlencoded");
  sreq.add_header("Accept", "application/json");
  if (src_type == "service_account" || !json_str(src["private_key"]).empty()) {
    std::string email = json_str(src["client_email"]);
    std::string pk = json_str(src["private_key"]);
    std::string kid = json_str(src["private_key_id"]);
    time_t now = time(nullptr);
    std::string hdr = "{\"alg\":\"RS256\",\"typ\":\"JWT\"";
    if (!kid.empty()) hdr += ",\"kid\":\"" + json_escape(kid) + "\"";
    hdr += "}";
    std::string clm = "{\"iss\":\"" + json_escape(email) +
                      "\",\"scope\":\"https://www.googleapis.com/auth/cloud-platform\","
                      "\"aud\":\"" + json_escape(sreq.url) +
                      "\",\"exp\":" + std::to_string(now + 3600) +
                      ",\"iat\":" + std::to_string(now) + "}";
    std::string jwt;
    if (!sign_rs256_jwt(hdr, clm, pk, &jwt)) return -EIO;
    sreq.body =
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&"
        "assertion=" +
        url_encode(jwt);
  } else {
    sreq.body = "grant_type=refresh_token&refresh_token=" +
                url_encode(json_str(src["refresh_token"])) + "&client_id=" +
                url_encode(json_str(src["client_id"])) + "&client_secret=" +
                url_encode(json_str(src["client_secret"]));
  }
  HttpResponse sresp;
  int r = send_token_http_with_retry(transport, sreq, &sresp);
  if (r < 0) return r;
  if (!sresp.ok()) return -EACCES;
  auto sdoc = parse_json(sresp.body);
  src_token = sdoc ? json_str(sdoc["access_token"]) : "";
  if (src_token.empty()) return -EPROTO;

  // Step 2: exchange source token via IAM Credentials generateAccessToken.
  std::string scope = cfg_.scope.empty()
                          ? std::string(kGoogleDefaultScope)
                          : expand_google_scope_list(cfg_.scope);
  HttpRequest ireq;
  ireq.method = HttpMethod::kPost;
  ireq.url = imp_url;
  ireq.authenticated = false;
  ireq.add_header("Authorization", "Bearer " + src_token);
  ireq.add_header("Content-Type", "application/json");
  ireq.add_header("Accept", "application/json");
  ireq.body = "{\"scope\":" + format_iam_scope_json_array(scope) + "}";
  HttpResponse iresp;
  r = send_token_http_with_retry(transport, ireq, &iresp);
  if (r < 0) return r;
  if (!iresp.ok()) {
    LOG_ERROR("GCP impersonated_service_account failed: HTTP `", iresp.status);
    return -EACCES;
  }
  auto idoc = parse_json(iresp.body);
  std::string at = idoc ? json_str(idoc["accessToken"]) : "";
  if (at.empty()) return -EPROTO;
  struct timespec ts {};
  std::string exp_s = json_str(idoc["expireTime"]);
  *access_token = std::move(at);
  *expires_at = (!exp_s.empty() && parse_rfc3339(exp_s, &ts))
                    ? ts.tv_sec
                    : (time(nullptr) + 3600);
  return 0;
}

int OAuthTokenManager::refresh_external_account_adc(IHttpTransport *transport,
                                                    std::string *access_token,
                                                    time_t *expires_at) {
  auto doc = parse_json(adc_raw_json_);
  if (!doc) return -EINVAL;
  std::string sts_url = json_str(doc["token_url"]);
  std::string audience = json_str(doc["audience"]);
  std::string subject_type = json_str(doc["subject_token_type"]);
  auto csrc = doc["credential_source"];
  if (sts_url.empty() || audience.empty() || !csrc) return -EINVAL;

  // Step 1: obtain external subject token from file or local URL.
  std::string subject_token;
  std::string file_path = json_str(csrc["file"]);
  std::string url = json_str(csrc["url"]);
  if (!file_path.empty()) {
    std::string raw;
    if (!read_small_file(file_path, &raw, nullptr)) return -EACCES;
    auto fmt = csrc["format"];
    if (fmt && json_str(fmt["type"]) == "json") {
      auto j = parse_json(raw);
      std::string fld = json_str(fmt["subject_token_field_name"]);
      subject_token = (j && !fld.empty()) ? json_str(j[fld]) : "";
    } else {
      subject_token = raw;
      while (!subject_token.empty() &&
             (subject_token.back() == '\n' || subject_token.back() == '\r' ||
              subject_token.back() == ' ')) {
        subject_token.pop_back();
      }
    }
  } else if (!url.empty()) {
    HttpRequest ureq;
    ureq.method = HttpMethod::kGet;
    ureq.url = url;
    ureq.authenticated = false;
    auto hdrs = csrc["headers"];
    if (hdrs) {
      for (size_t i = 0; i < hdrs.num_children(); i++) {
        auto h = hdrs.get(i);
        auto hk = h.key();
        std::string hv = json_str(h);
        if (!hk.empty() && !hv.empty()) {
          ureq.add_header(std::string(hk.data(), hk.size()), std::move(hv));
        }
      }
    }
    HttpResponse uresp;
    int r = send_token_http_with_retry(transport, ureq, &uresp);
    if (r < 0 || !uresp.ok()) return -EACCES;
    auto fmt = csrc["format"];
    if (fmt && json_str(fmt["type"]) == "json") {
      auto j = parse_json(uresp.body);
      std::string fld = json_str(fmt["subject_token_field_name"]);
      subject_token = (j && !fld.empty()) ? json_str(j[fld]) : "";
    } else {
      subject_token = uresp.body;
    }
  }
  if (subject_token.empty()) return -EACCES;

  // Step 2: STS token exchange.
  std::string scope = cfg_.scope.empty()
                          ? std::string(kGoogleDefaultScope)
                          : expand_google_scope_list(cfg_.scope);
  HttpRequest sreq;
  sreq.method = HttpMethod::kPost;
  sreq.url = sts_url;
  sreq.authenticated = false;
  sreq.add_header("Content-Type", "application/x-www-form-urlencoded");
  sreq.add_header("Accept", "application/json");
  sreq.body =
      "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange"
      "&requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token"
      "&audience=" +
      url_encode(audience) + "&scope=" + url_encode(scope) +
      "&subject_token_type=" + url_encode(subject_type) +
      "&subject_token=" + url_encode(subject_token);
  HttpResponse sresp;
  int r = send_token_http_with_retry(transport, sreq, &sresp);
  if (r < 0) return r;
  if (!sresp.ok()) return -EACCES;
  auto sdoc = parse_json(sresp.body);
  std::string sts_tok = sdoc ? json_str(sdoc["access_token"]) : "";
  if (sts_tok.empty()) return -EPROTO;
  int64_t exp_in = json_int(sdoc["expires_in"], 3600);
  if (exp_in <= 0) exp_in = 3600;

  // Step 3 (optional): impersonate service account if configured.
  std::string imp_url = json_str(doc["service_account_impersonation_url"]);
  if (imp_url.empty()) {
    *access_token = std::move(sts_tok);
    *expires_at = time(nullptr) + exp_in;
    return 0;
  }
  HttpRequest ireq;
  ireq.method = HttpMethod::kPost;
  ireq.url = imp_url;
  ireq.authenticated = false;
  ireq.add_header("Authorization", "Bearer " + sts_tok);
  ireq.add_header("Content-Type", "application/json");
  ireq.body = "{\"scope\":" + format_iam_scope_json_array(scope) + "}";
  HttpResponse iresp;
  r = send_token_http_with_retry(transport, ireq, &iresp);
  if (r < 0) return r;
  if (!iresp.ok()) return -EACCES;
  auto idoc = parse_json(iresp.body);
  std::string at = idoc ? json_str(idoc["accessToken"]) : "";
  if (at.empty()) return -EPROTO;
  struct timespec ts {};
  std::string exp_s = json_str(idoc["expireTime"]);
  *access_token = std::move(at);
  *expires_at = (!exp_s.empty() && parse_rfc3339(exp_s, &ts))
                    ? ts.tv_sec
                    : (time(nullptr) + 3600);
  return 0;
}

int OAuthTokenManager::refresh_baidu_online_api(
    IHttpTransport *transport, const std::string &refresh_token,
    std::string *access_token, time_t *expires_at,
    std::string *new_refresh_token) {
  std::string base = cfg_.api_url_address.empty()
                         ? std::string("https://api.alistgo.com/alist/baidu/refresh")
                         : cfg_.api_url_address;
  const std::string lower_base = to_lower_ascii(base);
  const bool prefer_get_query =
      lower_base.find("oplist.org") != std::string::npos ||
      lower_base.find("renewapi") != std::string::npos ||
      lower_base.find("refresh_token=") != std::string::npos;

  auto build_get_req = [&]() -> HttpRequest {
    HttpRequest greq;
    greq.method = HttpMethod::kGet;
    if (lower_base.find("refresh_token=") != std::string::npos) {
      greq.url = base;
    } else {
      greq.url = base + (base.find('?') == std::string::npos ? "?" : "&") +
                 "refresh_token=" + url_encode(refresh_token);
    }
    greq.authenticated = false;
    greq.add_header("Accept", "application/json");
    return greq;
  };

  HttpRequest req;
  if (prefer_get_query) {
    req = build_get_req();
  } else {
    req.method = HttpMethod::kPost;
    req.url = base;
    req.authenticated = false;
    req.add_header("Content-Type", "application/json");
    req.add_header("Accept", "application/json");
    req.body = "{\"refresh_token\":\"" + json_escape(refresh_token) + "\"}";
  }
  HttpResponse resp;
  int r = send_token_http_with_retry(transport, req, &resp);
  if (r < 0) return r;
  if (!prefer_get_query && resp.status == 405) {
    // Fallback to OpenList GET/query proxy contract if POST is rejected.
    HttpRequest greq = build_get_req();
    resp = HttpResponse{};
    r = send_token_http_with_retry(transport, greq, &resp);
    if (r < 0) return r;
  }
  if (!resp.ok()) {
    LOG_ERROR("Baidu online API token refresh failed: HTTP `", resp.status);
    return resp.status == 400 || resp.status == 401
               ? -EACCES
               : http_status_to_errno(resp.status);
  }
  auto doc = parse_json(resp.body);
  if (!doc) return -EPROTO;
  std::string at = json_str(doc["access_token"]);
  if (at.empty() && doc["data"]) {
    at = json_str(doc["data"]["access_token"]);
  }
  if (at.empty()) return -EPROTO;
  int64_t exp_in = json_int(doc["expires_in"], 0);
  if (exp_in <= 0 && doc["data"]) exp_in = json_int(doc["data"]["expires_in"], 0);
  if (exp_in <= 0) exp_in = 2592000;
  std::string rt = json_str(doc["refresh_token"]);
  if (rt.empty() && doc["data"]) rt = json_str(doc["data"]["refresh_token"]);
  *access_token = std::move(at);
  *expires_at = time(nullptr) + exp_in;
  *new_refresh_token = std::move(rt);
  return 0;
}

int OAuthTokenManager::refresh(IHttpTransport *transport,
                               const std::string &refresh_token,
                               std::string *access_token, time_t *expires_at,
                               std::string *new_refresh_token) {
  if (cfg_.provider == Provider::kGoogleDrive) {
    if (use_gcp_metadata_) {
      return refresh_gcp_metadata(transport, access_token, expires_at);
    }
    if (use_impersonated_adc_) {
      return refresh_impersonated_adc(transport, access_token, expires_at);
    }
    if (use_external_account_adc_) {
      return refresh_external_account_adc(transport, access_token, expires_at);
    }
  }
  if (cfg_.provider == Provider::kBaidu) {
    if (cfg_.use_online_api && !refresh_token.empty()) {
      return refresh_baidu_online_api(transport, refresh_token, access_token,
                                      expires_at, new_refresh_token);
    }
    if (refresh_token.empty()) {
      LOG_ERROR("Baidu access_token-only mode cannot refresh an expired token");
      return -EACCES;
    }
  }

  HttpRequest req;
  req.method = HttpMethod::kPost;
  req.url = cfg_.token_url;
  req.authenticated = false;
  req.add_header("Content-Type", "application/x-www-form-urlencoded");
  req.add_header("Accept", "application/json");
  if (cfg_.provider == Provider::kGoogleDrive && use_service_account_) {
    std::string assertion;
    int jr = build_service_account_jwt(&assertion);
    if (jr < 0) return jr;
    req.body =
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&"
        "assertion=" +
        url_encode(assertion);
  } else if (cfg_.provider == Provider::kOneDrive &&
             cfg_.auth_mode == "client_credentials") {
    if (use_azure_cert_) {
      std::string assertion;
      int jr = build_azure_cert_jwt(&assertion);
      if (jr < 0) return jr;
      req.body =
          "grant_type=client_credentials&client_id=" +
          url_encode(cfg_.client_id) +
          "&client_assertion_type="
          "urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"
          "&client_assertion=" +
          url_encode(assertion);
    } else {
      req.body = "grant_type=client_credentials&client_id=" +
                 url_encode(cfg_.client_id) + "&client_secret=" +
                 url_encode(cfg_.client_secret);
    }
    if (!cfg_.scope.empty()) {
      req.body += "&scope=" + url_encode(cfg_.scope);
    }
  } else {
    req.body = "grant_type=refresh_token&refresh_token=" +
               url_encode(refresh_token) + "&client_id=" +
               url_encode(cfg_.client_id);
    if (!cfg_.client_secret.empty()) {
      req.body += "&client_secret=" + url_encode(cfg_.client_secret);
    }
    // Only send scope on refresh_token when explicitly requested on OneDrive:
    // Google OAuth2 refresh rejects shorthand/narrowing scope overrides, and
    // injecting a default OneDrive scope breaks imported read-only/Sites tokens.
    if (cfg_.provider == Provider::kOneDrive && cfg_.scope_explicit &&
        !cfg_.scope.empty()) {
      req.body += "&scope=" + url_encode(cfg_.scope);
    }
  }

  RetryPolicy policy;
  policy.max_attempts = 4;
  for (int attempt = 1;; attempt++) {
    HttpResponse resp;
    int r = transport->send(req, resp);
    if (r < 0) {
      if (attempt >= policy.max_attempts) {
        LOG_ERROR("OAuth token refresh failed: transport error `", r);
        return r;
      }
      sleep_us(policy.delay_us(attempt));
      continue;
    }
    if (resp.ok()) {
      auto doc = parse_json(resp.body);
      std::string at = json_str(doc["access_token"]);
      if (at.empty()) {
        LOG_ERROR("OAuth token response carries no access_token");
        return -EPROTO;
      }
      int64_t expires_in = json_int(doc["expires_in"], 3600);
      if (expires_in <= 0) expires_in = 3600;
      *access_token = std::move(at);
      *expires_at = time(nullptr) + expires_in;
      *new_refresh_token = json_str(doc["refresh_token"]);
      LOG_INFO("refreshed ` access token, expires in ` s",
               provider_name(cfg_.provider), expires_in);
      return 0;
    }
    if (RetryPolicy::is_retryable_status(resp.status) &&
        attempt < policy.max_attempts) {
      sleep_us(policy.delay_us(attempt, resp.header("Retry-After")));
      continue;
    }

    auto doc = parse_json(resp.body);
    std::string err = json_str(doc["error"]);
    std::string desc = json_str(doc["error_description"]).substr(0, 300);
    LOG_ERROR("OAuth token refresh failed: HTTP ` ` `", resp.status, err,
              desc);
    if (err == "invalid_grant") {
      LOG_ERROR("the refresh token was rejected; re-authorize and update the cloud drive config");
    }
    if (resp.status == 400 || resp.status == 401) return -EACCES;
    return http_status_to_errno(resp.status);
  }
}

namespace {

// Losslessly patches only top-level "refresh_token", "access_token", and
// "expiry" string fields inside an existing JSON object on disk, preserving
// all other keys, formatting, unknown fields, and user edits (and never
// writing back in-memory overrides from CLI subcommands or finalize() defaults
// such as OneDrive scope).
bool patch_top_level_json_tokens(std::string_view raw,
                                 const std::string &refresh_token,
                                 const std::string &access_token,
                                 time_t expires_at, std::string *out) {
  if (!out || !parse_json(raw)) return false;

  auto skip_ws = [&](size_t &p) {
    while (p < raw.size() && (raw[p] == ' ' || raw[p] == '\t' ||
                              raw[p] == '\r' || raw[p] == '\n')) {
      p++;
    }
  };
  auto parse_str = [&](size_t &p, std::string *unescaped) -> bool {
    if (p >= raw.size() || raw[p] != '"') return false;
    p++;
    std::string val;
    while (p < raw.size()) {
      char c = raw[p++];
      if (c == '"') {
        if (unescaped) *unescaped = std::move(val);
        return true;
      }
      if (c == '\\') {
        if (p >= raw.size()) return false;
        char e = raw[p++];
        switch (e) {
          case '"':
          case '\\':
          case '/':
            val.push_back(e);
            break;
          case 'b':
            val.push_back('\b');
            break;
          case 'f':
            val.push_back('\f');
            break;
          case 'n':
            val.push_back('\n');
            break;
          case 'r':
            val.push_back('\r');
            break;
          case 't':
            val.push_back('\t');
            break;
          case 'u':
            if (p + 4 > raw.size()) return false;
            val.append("\\u");
            val.append(raw.substr(p, 4));
            p += 4;
            break;
          default:
            val.push_back(e);
            break;
        }
      } else {
        val.push_back(c);
      }
    }
    return false;
  };
  auto skip_value = [&](size_t &p) -> bool {
    skip_ws(p);
    if (p >= raw.size()) return false;
    if (raw[p] == '"') {
      return parse_str(p, nullptr);
    }
    if (raw[p] == '{' || raw[p] == '[') {
      int depth = 0;
      while (p < raw.size()) {
        char c = raw[p];
        if (c == '"') {
          if (!parse_str(p, nullptr)) return false;
          continue;
        }
        if (c == '{' || c == '[') {
          depth++;
        } else if (c == '}' || c == ']') {
          depth--;
          p++;
          if (depth == 0) return true;
          continue;
        }
        p++;
      }
      return false;
    }
    size_t start = p;
    while (p < raw.size() && raw[p] != ',' && raw[p] != '}' && raw[p] != ']' &&
           raw[p] != ' ' && raw[p] != '\t' && raw[p] != '\r' &&
           raw[p] != '\n') {
      p++;
    }
    return p > start;
  };

  size_t p = 0;
  skip_ws(p);
  if (p >= raw.size() || raw[p] != '{') return false;
  p++;

  std::vector<std::pair<std::string, std::string>> updates;
  if (!refresh_token.empty()) {
    updates.emplace_back("refresh_token",
                         "\"" + json_escape(refresh_token) + "\"");
  }
  if (!access_token.empty() && expires_at > 0) {
    updates.emplace_back("access_token",
                         "\"" + json_escape(access_token) + "\"");
    updates.emplace_back("expiry", "\"" + format_rfc3339_utc(expires_at) + "\"");
  }
  if (updates.empty()) {
    *out = std::string(raw);
    return true;
  }

  struct Replacement {
    size_t start;
    size_t end;
    std::string val;
  };
  std::vector<Replacement> repls;
  std::unordered_set<std::string> seen;
  size_t member_count = 0;
  size_t last_member_end = p;
  size_t close_brace = std::string_view::npos;

  skip_ws(p);
  if (p < raw.size() && raw[p] == '}') {
    close_brace = p;
  } else {
    while (p < raw.size()) {
      skip_ws(p);
      std::string key;
      if (!parse_str(p, &key)) return false;
      skip_ws(p);
      if (p >= raw.size() || raw[p] != ':') return false;
      p++;
      skip_ws(p);
      size_t vstart = p;
      if (!skip_value(p)) return false;
      size_t vend = p;
      member_count++;
      last_member_end = vend;
      for (const auto &u : updates) {
        if (u.first == key) {
          repls.push_back({vstart, vend, u.second});
          seen.insert(key);
          break;
        }
      }
      skip_ws(p);
      if (p >= raw.size()) return false;
      if (raw[p] == ',') {
        p++;
        continue;
      }
      if (raw[p] == '}') {
        close_brace = p;
        break;
      }
      return false;
    }
  }
  if (close_brace == std::string_view::npos) return false;

  std::string missing_suffix;
  for (const auto &u : updates) {
    if (seen.count(u.first) == 0) {
      if (member_count > 0 || !missing_suffix.empty()) {
        missing_suffix += ",\n";
      } else {
        missing_suffix += "\n";
      }
      missing_suffix += "  \"" + u.first + "\": " + u.second;
    }
  }

  std::string result;
  result.reserve(raw.size() + missing_suffix.size() + 128);
  size_t cur = 0;
  for (const auto &r : repls) {
    result.append(raw.substr(cur, r.start - cur));
    result.append(r.val);
    cur = r.end;
  }
  if (!missing_suffix.empty()) {
    size_t ins = (member_count > 0) ? last_member_end : close_brace;
    result.append(raw.substr(cur, ins - cur));
    result.append(missing_suffix);
    if (member_count == 0) result.push_back('\n');
    result.append(raw.substr(ins));
  } else {
    result.append(raw.substr(cur));
  }
  if (!parse_json(result)) return false;
  *out = std::move(result);
  return true;
}

std::atomic<uint64_t> g_persist_tmp_seq{0};

}  // namespace

bool OAuthTokenManager::persist_tokens(const std::string &refresh_token,
                                       const std::string &access_token,
                                       time_t expires_at) {
  if (config_path_.empty()) return true;

  std::string text;
  std::string disk_raw;
  std::string read_err;
  bool patched_existing = false;
  if (read_small_file(config_path_, &disk_raw, &read_err)) {
    patched_existing = patch_top_level_json_tokens(
        disk_raw, refresh_token, access_token, expires_at, &text);
  }
  if (!patched_existing) {
    CloudDriveConfig updated = cfg_;
    updated.refresh_token = refresh_token;
    updated.access_token = access_token;
    updated.access_token_expiry = expires_at;
    text = updated.to_json();
  }

  uint64_t seq = g_persist_tmp_seq.fetch_add(1, std::memory_order_relaxed) + 1;
  std::string tmp = config_path_ + ".tmp." + std::to_string(getpid()) + "." +
                    std::to_string(seq);
  int fd = ::open(tmp.c_str(),
                  O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) {
    LOG_ERROR("failed to persist OAuth tokens to `: errno `; the mount keeps working but may need re-authorization after a restart",
              config_path_, errno);
    return false;
  }
  (void)::fchmod(fd, 0600);
  size_t done = 0;
  bool ok = true;
  while (done < text.size()) {
    ssize_t n = ::write(fd, text.data() + done, text.size() - done);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      ok = false;
      break;
    }
    done += n;
  }
  ok = ok && ::fsync(fd) == 0;
  ::close(fd);
  if (!ok || ::rename(tmp.c_str(), config_path_.c_str()) != 0) {
    LOG_ERROR("failed to persist OAuth tokens to `: errno `",
              config_path_, errno);
    ::unlink(tmp.c_str());
    return false;
  }
  fsync_parent_dir(config_path_);
  LOG_INFO("persisted updated OAuth tokens to `", config_path_);
  return true;
}

}  // namespace clouddrive
}  // namespace OssFileSystem

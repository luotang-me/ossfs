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

#include "process_creds.h"

#include <openssl/crypto.h>

#include "common/diagnostic_log.h"
#include "common/logger.h"
#include "common/macros.h"
#include "common/utils.h"

namespace OssFileSystem {

ProcessCredentialsProvider::ProcessCredentialsProvider(
    std::string_view cmd, uint64_t refresh_interval_sec, bool backoff_enabled)
    : CredentialsProvider(refresh_interval_sec, backoff_enabled), cmd_(cmd) {
  int r = split_command_tokens(cmd_, args_);
  if (r != 0) {
    LOG_ERROR("Failed to split command ` with r `",
              diagnostic_log::sanitize(redact_mount_options(cmd_), 256), r);
  }
}

int ProcessCredentialsProvider::get_credentials(ObjCredentials &out_creds,
                                                time_t &expiration) {
  if (args_.empty()) return -EINVAL;

  std::string stdout_output, stderr_output;
  DEFER({
    if (!stdout_output.empty()) {
      OPENSSL_cleanse(&stdout_output[0], stdout_output.size());
      stdout_output.clear();
    }
    if (!stderr_output.empty()) {
      OPENSSL_cleanse(&stderr_output[0], stderr_output.size());
      stderr_output.clear();
    }
  });
  int r = run_process_safe(args_, stdout_output, stderr_output, 1048576, 10);
  if (r != 0) {
    LOG_ERROR("Failed to run command '`' with r `, stderr is `",
              diagnostic_log::sanitize(redact_mount_options(cmd_), 256), r,
              diagnostic_log::sanitize(stderr_output, 512));
    return r;
  }

  CredentialsParser::Result creds_map;
  DEFER({
    for (auto &kv : creds_map) {
      if (!kv.second.empty()) {
        OPENSSL_cleanse(&kv.second[0], kv.second.size());
      }
    }
  });
  r = CredentialsParser::from_json(stdout_output, creds_map);
  if (r != 0) {
    LOG_ERROR("failed to parse credential from cmd: '`', error: `",
              diagnostic_log::sanitize(redact_mount_options(cmd_), 256), r);
    return r;
  }

  LOG_INFO("Success to get credential, expiration: `",
           creds_map[CredentialsParser::kExpiration]);

  out_creds = {creds_map[CredentialsParser::kAccessKeyId],
               creds_map[CredentialsParser::kAccessKeySecret],
               creds_map[CredentialsParser::kSecurityToken]};
  if (creds_map[CredentialsParser::kExpiration].empty()) {
    expiration = -1;
  } else {
    expiration = CredentialsParser::expiration_to_time(
        creds_map[CredentialsParser::kExpiration]);
  }

  return 0;
}
};  // namespace OssFileSystem

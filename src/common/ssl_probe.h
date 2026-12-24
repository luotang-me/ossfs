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

#pragma once

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace SSLProbe {

  // P30 (P1): Unified 9-path multi-distro CA bundle list shared with cd_http.cpp.
  inline const std::vector<std::string_view> &default_ca_bundle_paths() {
    static const std::vector<std::string_view> paths = {
        "/etc/ssl/certs/ca-certificates.crt",                  // Debian, Ubuntu, Gentoo
        "/etc/pki/tls/certs/ca-bundle.crt",                    // RHEL, CentOS, Fedora
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",   // RHEL7+/CentOS7+/Rocky
        "/etc/ssl/ca-bundle.pem",                              // OpenSUSE
        "/etc/pki/tls/cacert.pem",                             // RHEL/CentOS legacy
        "/etc/ssl/cert.pem",                                   // Alpine, Arch, macOS
        "/var/lib/ca-certificates/ca-bundle.pem",              // OpenSUSE Tumbleweed
        "/etc/ca-certificates/extracted/tls-ca-bundle.pem",    // Arch/Manjaro
        "/usr/share/ca-certificates/cacert.pem",               // Fallback CA store
    };
    return paths;
  }

  inline bool setup_ssl_env_impl() {
    const char *env_name = "SSL_CERT_FILE";
    const char *current_val = std::getenv(env_name);

    if (current_val) {
      std::filesystem::path p(current_val);
      std::error_code ec;
      if (std::filesystem::is_regular_file(p, ec) && !ec) {
        return true;
      }
    }

    for (const auto path_str : default_ca_bundle_paths()) {
      std::filesystem::path p(path_str);
      std::error_code ec;

      if (std::filesystem::is_regular_file(p, ec) && !ec) {
        if (setenv(env_name, p.string().c_str(), 1) == 0) {
          return true;
        } else {
          return false;
        }
      }
    }

    return false;
  }

inline bool setup_ssl_env() {
  return setup_ssl_env_impl();
}

}  // namespace SSLProbe

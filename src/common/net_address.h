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

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>
#include <string>

namespace OssFileSystem {

// P55 (P3-05): Dual-stack routable host IP discovery (inspired by ByteFuse
// common/address.{h,cc}). Filters loopback, link-local (169.254/16, fe80::/10),
// site-local (fec0::/10), multicast, and down interfaces; prefers global IPv6
// when available unless `prefer_ipv6 == false`.
inline bool is_routable_ipv4(const struct in_addr &addr) {
  uint32_t ip = ntohl(addr.s_addr);
  if (ip == 0) return false;
  if ((ip & 0xFF000000u) == 0x7F000000u) return false;  // 127.0.0.0/8 loopback
  if ((ip & 0xFFFF0000u) == 0xA9FE0000u) return false;  // 169.254.0.0/16 LL
  if ((ip & 0xF0000000u) == 0xE0000000u) return false;  // 224.0.0.0/4 mcast
  if (ip == 0xFFFFFFFFu) return false;
  return true;
}

inline bool is_routable_ipv6(const struct in6_addr &addr) {
  if (IN6_IS_ADDR_UNSPECIFIED(&addr)) return false;
  if (IN6_IS_ADDR_LOOPBACK(&addr)) return false;
  if (IN6_IS_ADDR_LINKLOCAL(&addr)) return false;
  if (IN6_IS_ADDR_SITELOCAL(&addr)) return false;
  if (IN6_IS_ADDR_MULTICAST(&addr)) return false;
  return true;
}

inline std::string discover_routable_host_ip(bool prefer_ipv6 = true) {
  // P58 (P2-5) + P76 (G71-P1-26): Respect `prefer_ipv6` strictly for env
  // overrides: when `prefer_ipv6 == true`, probe MY_HOST_IPV6 first then fall
  // back to MY_HOST_IP; when `prefer_ipv6 == false`, probe MY_HOST_IP first
  // then fall back to MY_HOST_IPV6.
  auto try_env_ipv6 = []() -> std::string {
    if (const char *env_v6 = ::getenv("MY_HOST_IPV6");
        env_v6 && env_v6[0] != '\0') {
      struct in6_addr v6 {};
      if (::inet_pton(AF_INET6, env_v6, &v6) == 1 && is_routable_ipv6(v6)) {
        return std::string(env_v6);
      }
    }
    return {};
  };
  auto try_env_host_ip = []() -> std::string {
    if (const char *env_ip = ::getenv("MY_HOST_IP");
        env_ip && env_ip[0] != '\0') {
      struct in_addr v4 {};
      struct in6_addr v6 {};
      if ((::inet_pton(AF_INET, env_ip, &v4) == 1 && is_routable_ipv4(v4)) ||
          (::inet_pton(AF_INET6, env_ip, &v6) == 1 && is_routable_ipv6(v6))) {
        return std::string(env_ip);
      }
    }
    return {};
  };
  if (prefer_ipv6) {
    if (std::string s = try_env_ipv6(); !s.empty()) return s;
    if (std::string s = try_env_host_ip(); !s.empty()) return s;
  } else {
    if (std::string s = try_env_host_ip(); !s.empty()) return s;
    if (std::string s = try_env_ipv6(); !s.empty()) return s;
  }
  struct ifaddrs *ifaddr = nullptr;
  if (::getifaddrs(&ifaddr) != 0 || !ifaddr) return {};
  std::string best_v6;
  std::string best_v4;
  for (struct ifaddrs *ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
    if (!ifa->ifa_addr) continue;
    if ((ifa->ifa_flags & IFF_UP) == 0 || (ifa->ifa_flags & IFF_LOOPBACK) != 0) {
      continue;
    }
    char buf[INET6_ADDRSTRLEN] = {};
    if (ifa->ifa_addr->sa_family == AF_INET6 && best_v6.empty()) {
      const auto *sin6 =
          reinterpret_cast<const struct sockaddr_in6 *>(ifa->ifa_addr);
      if (is_routable_ipv6(sin6->sin6_addr) &&
          ::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
        best_v6 = buf;
      }
    } else if (ifa->ifa_addr->sa_family == AF_INET && best_v4.empty()) {
      const auto *sin4 =
          reinterpret_cast<const struct sockaddr_in *>(ifa->ifa_addr);
      if (is_routable_ipv4(sin4->sin_addr) &&
          ::inet_ntop(AF_INET, &sin4->sin_addr, buf, sizeof(buf))) {
        best_v4 = buf;
      }
    }
  }
  ::freeifaddrs(ifaddr);
  if (prefer_ipv6 && !best_v6.empty()) return best_v6;
  if (!best_v4.empty()) return best_v4;
  if (!best_v6.empty()) return best_v6;

  // Fallback via gethostname() + getaddrinfo() if interface scan found nothing.
  char hbuf[256] = {};
  if (::gethostname(hbuf, sizeof(hbuf) - 1) == 0 && hbuf[0] != '\0') {
    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = nullptr;
    if (::getaddrinfo(hbuf, nullptr, &hints, &res) == 0 && res) {
      for (struct addrinfo *p = res; p; p = p->ai_next) {
        char abuf[INET6_ADDRSTRLEN] = {};
        if (p->ai_family == AF_INET6 && best_v6.empty()) {
          const auto *s6 =
              reinterpret_cast<const struct sockaddr_in6 *>(p->ai_addr);
          if (is_routable_ipv6(s6->sin6_addr) &&
              ::inet_ntop(AF_INET6, &s6->sin6_addr, abuf, sizeof(abuf))) {
            best_v6 = abuf;
          }
        } else if (p->ai_family == AF_INET && best_v4.empty()) {
          const auto *s4 =
              reinterpret_cast<const struct sockaddr_in *>(p->ai_addr);
          if (is_routable_ipv4(s4->sin_addr) &&
              ::inet_ntop(AF_INET, &s4->sin_addr, abuf, sizeof(abuf))) {
            best_v4 = abuf;
          }
        }
      }
      ::freeaddrinfo(res);
    }
  }
  if (prefer_ipv6 && !best_v6.empty()) return best_v6;
  if (!best_v4.empty()) return best_v4;
  return best_v6;
}

}  // namespace OssFileSystem

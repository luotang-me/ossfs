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

#include "common/fuse_bpf_filter.h"

#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <mutex>
#include <shared_mutex>

namespace OssFileSystem {

namespace {

std::shared_mutex g_filter_mu;
std::vector<std::shared_ptr<IFuseMetadataFilter>> g_filters;
std::atomic<bool> g_has_filters{false};

}  // namespace

FuseBpfProbeResult probe_fuse_bpf_support(const std::string &bpffs_path,
                                          const std::string &fuse_bpf_sysfs) {
  FuseBpfProbeResult res;
  struct utsname u {};
  if (::uname(&u) == 0) {
    (void)std::sscanf(u.release, "%d.%d", &res.kernel_major, &res.kernel_minor);
  }
  struct stat st {};
  if (!bpffs_path.empty() && ::stat(bpffs_path.c_str(), &st) == 0 &&
      S_ISDIR(st.st_mode)) {
    res.bpffs_available = true;
  }
  if (!fuse_bpf_sysfs.empty() && ::access(fuse_bpf_sysfs.c_str(), F_OK) == 0) {
    res.kernel_fuse_bpf_available = true;
  } else if (::access("/sys/module/fuse/parameters/enable_bpf", F_OK) == 0) {
    res.kernel_fuse_bpf_available = true;
  }
  res.can_load_bpf = (::geteuid() == 0);
  return res;
}

NameDenyMetadataFilter::NameDenyMetadataFilter(
    std::vector<std::string> exact_names, std::vector<std::string> prefixes,
    int deny_errno)
    : exact_names_(std::move(exact_names)),
      prefixes_(std::move(prefixes)),
      deny_errno_(deny_errno) {}

FuseFilterDecision NameDenyMetadataFilter::on_lookup(uint64_t /*parent*/,
                                                     std::string_view name,
                                                     uid_t /*uid*/,
                                                     gid_t /*gid*/) {
  for (const auto &ex : exact_names_) {
    if (name == ex) {
      return {FuseFilterAction::kDeny, deny_errno_};
    }
  }
  for (const auto &pfx : prefixes_) {
    if (!pfx.empty() && name.size() >= pfx.size() &&
        name.compare(0, pfx.size(), pfx) == 0) {
      return {FuseFilterAction::kDeny, deny_errno_};
    }
  }
  return {};
}

void register_fuse_metadata_filter(
    std::shared_ptr<IFuseMetadataFilter> filter) {
  if (!filter) return;
  std::unique_lock<std::shared_mutex> wl(g_filter_mu);
  g_filters.push_back(std::move(filter));
  g_has_filters.store(true, std::memory_order_release);
}

void clear_fuse_metadata_filters() {
  std::unique_lock<std::shared_mutex> wl(g_filter_mu);
  g_filters.clear();
  g_has_filters.store(false, std::memory_order_release);
}

bool has_fuse_metadata_filters() {
  return g_has_filters.load(std::memory_order_acquire);
}

FuseFilterDecision run_fuse_lookup_filters(uint64_t parent,
                                           std::string_view name, uid_t uid,
                                           gid_t gid) {
  if (__builtin_expect(!g_has_filters.load(std::memory_order_acquire), 1)) {
    return {};
  }
  std::shared_lock<std::shared_mutex> rl(g_filter_mu);
  for (const auto &f : g_filters) {
    auto d = f->on_lookup(parent, name, uid, gid);
    if (d.action != FuseFilterAction::kPassThrough) return d;
  }
  return {};
}

FuseFilterDecision run_fuse_getattr_filters(uint64_t nodeid, uid_t uid,
                                            gid_t gid) {
  if (__builtin_expect(!g_has_filters.load(std::memory_order_acquire), 1)) {
    return {};
  }
  std::shared_lock<std::shared_mutex> rl(g_filter_mu);
  for (const auto &f : g_filters) {
    auto d = f->on_getattr(nodeid, uid, gid);
    if (d.action != FuseFilterAction::kPassThrough) return d;
  }
  return {};
}

FuseFilterDecision run_fuse_open_filters(uint64_t nodeid, int flags, uid_t uid,
                                         gid_t gid) {
  if (__builtin_expect(!g_has_filters.load(std::memory_order_acquire), 1)) {
    return {};
  }
  std::shared_lock<std::shared_mutex> rl(g_filter_mu);
  for (const auto &f : g_filters) {
    auto d = f->on_open(nodeid, flags, uid, gid);
    if (d.action != FuseFilterAction::kPassThrough) return d;
  }
  return {};
}

}  // namespace OssFileSystem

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

#include <sys/types.h>

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace OssFileSystem {

// Runtime probe for Linux BPF filesystem and Google FUSE-BPF / ExtFUSE kernel
// fast-path availability.
struct FuseBpfProbeResult {
  int kernel_major = 0;
  int kernel_minor = 0;
  bool bpffs_available = false;
  bool kernel_fuse_bpf_available = false;
  bool can_load_bpf = false;
};

FuseBpfProbeResult probe_fuse_bpf_support(
    const std::string &bpffs_path = "/sys/fs/bpf",
    const std::string &fuse_bpf_sysfs = "/sys/fs/fuse/fuse_bpf");

enum class FuseFilterAction : uint8_t {
  kPassThrough = 0,  // Continue normal backend FUSE handler.
  kDeny = 1,         // Immediately reply with positive errno `err`.
};

struct FuseFilterDecision {
  FuseFilterAction action = FuseFilterAction::kPassThrough;
  int err = 0;  // Positive errno (e.g. ENOENT, EACCES) when action == kDeny.
};

// Pluggable userspace metadata fast-path filter modeled after FUSE-BPF /
// ExtFUSE lookup/getattr/open short-circuit hooks. When no filters are
// registered, the hot path pays only a single predicted-not-taken atomic load.
class IFuseMetadataFilter {
 public:
  virtual ~IFuseMetadataFilter() = default;

  virtual FuseFilterDecision on_lookup(uint64_t parent, std::string_view name,
                                       uid_t uid, gid_t gid) {
    (void)parent;
    (void)name;
    (void)uid;
    (void)gid;
    return {};
  }

  virtual FuseFilterDecision on_getattr(uint64_t nodeid, uid_t uid, gid_t gid) {
    (void)nodeid;
    (void)uid;
    (void)gid;
    return {};
  }

  virtual FuseFilterDecision on_open(uint64_t nodeid, int flags, uid_t uid,
                                     gid_t gid) {
    (void)nodeid;
    (void)flags;
    (void)uid;
    (void)gid;
    return {};
  }
};

// Built-in negative-lookup filter that rejects noisy OS/desktop probe filenames
// (e.g. ".DS_Store", "Thumbs.db", "._*") with instant -ENOENT in <1us and zero
// backend/cloud RPCs.
class NameDenyMetadataFilter : public IFuseMetadataFilter {
 public:
  NameDenyMetadataFilter(std::vector<std::string> exact_names,
                         std::vector<std::string> prefixes = {},
                         int deny_errno = 2 /*ENOENT*/);

  FuseFilterDecision on_lookup(uint64_t parent, std::string_view name,
                               uid_t uid, gid_t gid) override;

 private:
  std::vector<std::string> exact_names_;
  std::vector<std::string> prefixes_;
  int deny_errno_;
};

// Process-wide registry (thread-safe; zero-lock fast check when empty).
void register_fuse_metadata_filter(
    std::shared_ptr<IFuseMetadataFilter> filter);
void clear_fuse_metadata_filters();
bool has_fuse_metadata_filters();

FuseFilterDecision run_fuse_lookup_filters(uint64_t parent,
                                           std::string_view name, uid_t uid,
                                           gid_t gid);
FuseFilterDecision run_fuse_getattr_filters(uint64_t nodeid, uid_t uid,
                                            gid_t gid);
FuseFilterDecision run_fuse_open_filters(uint64_t nodeid, int flags, uid_t uid,
                                         gid_t gid);

}  // namespace OssFileSystem

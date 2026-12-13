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

#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace OssFileSystem {

enum class WorkloadProfile {
  kGeneral,
  kAiTraining,
  kCheckpoint,
  kStreaming,
  kLowMem,
};

struct ProfilePreset {
  const char *flag_name;
  const char *value;
};

inline bool parse_workload_profile(std::string_view name,
                                   WorkloadProfile *out) {
  if (name.empty() || name == "general") {
    if (out) *out = WorkloadProfile::kGeneral;
    return true;
  }
  if (name == "ai-training") {
    if (out) *out = WorkloadProfile::kAiTraining;
    return true;
  }
  if (name == "checkpoint") {
    if (out) *out = WorkloadProfile::kCheckpoint;
    return true;
  }
  if (name == "streaming") {
    if (out) *out = WorkloadProfile::kStreaming;
    return true;
  }
  if (name == "low-mem") {
    if (out) *out = WorkloadProfile::kLowMem;
    return true;
  }
  return false;
}

// Returns recommended flag overrides for each workload profile (inspired by
// gcsfuse / Mountpoint-S3 / 3FS operational presets). Callers only apply an
// entry when the user did NOT explicitly specify that flag on CLI or conf.
inline std::vector<ProfilePreset> get_workload_profile_presets(
    WorkloadProfile profile) {
  switch (profile) {
    case WorkloadProfile::kGeneral:
      return {};
    case WorkloadProfile::kAiTraining:
      return {
          // Allow kernel Page Cache + Linux 6.x-7.4 FUSE Large Folios and
          // Linux 6.9+ FUSE_PASSTHROUGH for repeated multi-epoch reads.
          {"direct_io", "false"},
          {"writeback_cache", "false"},
          {"fuse_passthrough", "true"},
          {"fuse_io_uring", "auto"},
          {"fuse_io_uring_q_depth", "16"},
          {"fuse_io_uring_async_workers", "-1"},
          {"fuse_io_uring_bufpool", "auto"},
          {"fuse_no_interrupt", "true"},
          {"fuse_clone_fd", "true"},
          {"fuse_splice_write", "true"},
          {"readdirplus", "true"},
          {"attr_timeout", "60"},
          {"negative_timeout", "60"},
          {"kernel_readdir_cache_timeout", "60"},
          {"fuse_max_background", "256"},
          {"fuse_max_readahead", "67108864"},
      };
    case WorkloadProfile::kCheckpoint:
      return {
          // Coalesce bursty checkpoint writes in kernel page cache, allow
          // parallel O_DIRECT writers, disable conflicting passthrough, and
          // bound crash-recovery RPO via 3FS-style 5s periodic_sync.
          {"writeback_cache", "true"},
          {"fuse_passthrough", "false"},
          {"direct_io", "false"},
          {"fuse_parallel_direct_writes", "true"},
          {"fuse_io_uring", "auto"},
          {"fuse_clone_fd", "true"},
          {"fuse_max_write", "1048576"},
          {"fuse_max_background", "256"},
          {"periodic_sync_interval_sec", "5"},
          {"sync_upload", "true"},
      };
    case WorkloadProfile::kStreaming:
      return {
          // Single-pass large sequential reads/ETL without polluting host page
          // cache or paying double-buffering memory overhead.
          {"direct_io", "true"},
          {"fuse_direct_io_allow_mmap", "true"},
          {"fuse_passthrough", "false"},
          {"writeback_cache", "false"},
          {"fuse_io_uring", "auto"},
          {"fuse_clone_fd", "true"},
          {"fuse_splice_write", "true"},
          {"fuse_max_readahead", "67108864"},
          {"attr_timeout", "30"},
          {"negative_timeout", "30"},
      };
    case WorkloadProfile::kLowMem:
      return {
          // Tight memory footprint for small containers / 1-2 GiB VMs.
          {"direct_io", "true"},
          {"fuse_io_uring", "auto"},
          {"fuse_io_uring_q_depth", "8"},
          {"fuse_io_uring_async_workers", "8"},
          {"fuse_io_uring_bufpool", "auto"},
          {"fuse_threads", "16"},
          {"fuse_max_background", "64"},
          {"fuse_max_readahead", "8388608"},
          {"max_inode_cache_count", "50000"},
          {"prefetch_concurrency", "32"},
          {"prefetch_concurrency_per_file", "8"},
      };
  }
  return {};
}

// Applies preset flags for profile_name to any flag not explicitly set by the
// user. Returns the list of (flag_name, applied_value) pairs that took effect.
inline std::vector<std::pair<std::string, std::string>> apply_workload_profile(
    std::string_view profile_name,
    const std::function<bool(std::string_view)> &is_explicit,
    const std::function<bool(const char *, const char *)> &set_option) {
  std::vector<std::pair<std::string, std::string>> applied;
  WorkloadProfile profile = WorkloadProfile::kGeneral;
  if (!parse_workload_profile(profile_name, &profile)) {
    return applied;
  }
  for (const auto &preset : get_workload_profile_presets(profile)) {
    if (is_explicit && is_explicit(preset.flag_name)) {
      continue;
    }
    if (set_option && set_option(preset.flag_name, preset.value)) {
      applied.emplace_back(preset.flag_name, preset.value);
    }
  }
  return applied;
}

}  // namespace OssFileSystem

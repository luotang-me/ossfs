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

#include <cstdint>
#include <string>

namespace OssFileSystem {

// Linux kernel BDI (/sys/class/bdi/<maj>:<min>/ or virtiofs BDI) tuning
// configuration for FUSE and VDUSE virtiofs mounts. Linux initializes every
// FUSE/virtiofs superblock with ra_pages=32 (128 KiB), max_ratio=1 (~1% of
// dirty page budget), min_ratio=0, and strict_limit=1, and fuse_init_reply()
// only clamps ra_pages downward — never raising it even when FUSE_INIT
// negotiates a larger max_readahead.
struct FuseBdiTuningConfig {
  // -1 = auto min(negotiated_max_readahead / 1024, 4096) KiB;
  //  0 = do not modify read_ahead_kb;
  // >0 = explicit KiB value.
  int64_t read_ahead_kb = -1;

  // -1 = auto (25 when writeback_cache=true, else unchanged);
  // 0..100 = explicit percentage of global dirty-page limit.
  int32_t max_ratio = -1;

  // -1 = leave kernel default unchanged; 0 = disable strict_limit; 1 = enable.
  int32_t strict_limit = -1;

  // -1 = leave kernel default unchanged;
  // 0..100 = explicit minimum dirty-page budget share.
  int32_t min_ratio = -1;
};

struct FuseBdiTuningResult {
  bool resolved_dev = false;
  unsigned int dev_major = 0;
  unsigned int dev_minor = 0;
  std::string bdi_dir;
  bool read_ahead_written = false;
  int64_t read_ahead_kb_applied = -1;
  bool max_ratio_written = false;
  int32_t max_ratio_applied = -1;
  bool strict_limit_written = false;
  int32_t strict_limit_applied = -1;
  bool min_ratio_written = false;
  int32_t min_ratio_applied = -1;
  std::string error;
};

// Resolves negative "auto" fields in *cfg based on negotiated FUSE parameters.
void resolve_fuse_bdi_defaults(FuseBdiTuningConfig *cfg,
                               uint32_t negotiated_max_readahead,
                               bool writeback_cache);

// Resolves the FUSE / virtiofs device major:minor for mountpoint by inspecting
// mountinfo (avoiding a blocking VFS stat() call on an initializing mount),
// falling back to ::stat(mountpoint) only when allow_stat_fallback is true.
bool resolve_mount_dev_major_minor(
    const std::string &mountpoint, unsigned int *major_out,
    unsigned int *minor_out,
    const std::string &mountinfo_path = "/proc/self/mountinfo",
    bool allow_stat_fallback = true);

// Applies configured BDI parameters to <sysfs_bdi_root>/<maj>:<min>/*.
// When has_override_dev is true, skips mountpoint lookup and uses the provided
// device numbers (used by unit tests with synthetic sysfs trees).
FuseBdiTuningResult apply_fuse_bdi_tuning(
    const std::string &mountpoint, const FuseBdiTuningConfig &cfg,
    const std::string &sysfs_bdi_root = "/sys/class/bdi",
    bool has_override_dev = false, unsigned int override_major = 0,
    unsigned int override_minor = 0,
    const std::string &mountinfo_path = "/proc/self/mountinfo");

// Schedules a cancellable background one-shot post-init tuner that waits for
// the kernel to finish processing FUSE_INIT reply before writing sysfs BDI
// knobs (avoiding both init-time VFS deadlock and post-init ra_pages clamping).
void schedule_post_init_fuse_bdi_tuning(std::string mountpoint,
                                        FuseBdiTuningConfig cfg,
                                        uint32_t negotiated_max_readahead,
                                        bool writeback_cache,
                                        uint32_t initial_delay_ms = 50);

// Cancels and joins any pending post-init BDI tuner thread (called from
// ossfs2_destroy() to guarantee clean shutdown with zero leaked threads).
void cancel_post_init_fuse_bdi_tuning();

}  // namespace OssFileSystem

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

#include "options.h"

#include <algorithm>
#include <limits>

#include "common/control_error.h"
#include "common/utils.h"
#include "workload_profile.h"

OptionsRegistry::ContainerType OptionsRegistry::options_;
const std::set<std::string> OptionsRegistry::kSensitiveOptions = {
    "oss_access_key_id",
    "oss_access_key_secret",
    "oss_additional_headers",
    "http_proxy",
    "p2p_auth_secret",
};

const std::string_view OptionsRegistry::kCategoryNames[] = {
    "GeneralOptions",        "FileSystemOptions", "OssBucketOptions",
    "OssCredentialsOptions", "CachingOptions",    "OssClientOptions",
    "LoggingOptions",        "AdvancedOptions",
};

static_assert(sizeof(OptionsRegistry::kCategoryNames) /
                      sizeof(std::string_view) ==
                  OptionsRegistry::OptionCategory::kCount,
              "kCategoryNames size mismatch");

std::vector<std::string> OptionsRegistry::get_inapplicable_options(
    bool is_hdfs,
    const std::function<bool(std::string_view)> &is_explicitly_set) {
  uint8_t current_mode = is_hdfs ? kModeHdfs : kModeOss;
  std::vector<std::string> result;
  for (const auto &category : options_) {
    for (const auto &option : category) {
      if (option.modes & current_mode) continue;
      if (!is_explicitly_set(option.name)) continue;
      result.push_back(option.name);
    }
  }
  return result;
}

// ==================== General options ====================
DEFINE_OPTION(d, bool, false, "Run ossfs2 in foreground debugging mode",
              kGeneralOptions, false, false, kModeAll);
DEFINE_OPTION(f, bool, false, "Run ossfs2 in the foreground mode",
              kGeneralOptions, false, false, kModeAll);
DEFINE_OPTION(nonempty, bool, false, "Enable mounting to a non-empty directory",
              kGeneralOptions, true, false, kModeAll);
DEFINE_OPTION(total_mem_limit, string, "0",
              "The total memory soft limit. 0 means no limit", kGeneralOptions,
              false, false, kModeOss);

static bool validate_bytes_string(const char *flagname,
                                  const std::string &value) {
  return parse_bytes_string(value).has_value();
}
DEFINE_validator(total_mem_limit, &validate_bytes_string);

DEFINE_OPTION(memory_target, string, "0",
              "Target process memory budget for cgroup/adaptive backpressure "
              "(e.g. 512M, 2G; 0 = auto-detect cgroup v1/v2 or host memory)",
              kGeneralOptions, false, false, kModeAll);
DEFINE_validator(memory_target, &validate_bytes_string);

DEFINE_OPTION(numa_pinning, string, "auto",
              "NUMA 1:1 thread affinity pinning mode for FUSE/network/async "
              "workers (off, auto = enable on multi-NUMA hosts, on)",
              kGeneralOptions, false, true, kModeAll);
static bool validate_numa_pinning(const char *flagname,
                                  const std::string &value) {
  return value == "off" || value == "auto" || value == "on";
}
DEFINE_validator(numa_pinning, &validate_numa_pinning);

DEFINE_OPTION(total_rw_mem_ratio, double, 0.6,
              "The ratio of total memory allocated for read/write operations",
              kGeneralOptions, true, true, kModeOss);
static bool validate_total_rw_mem_ratio(const char *flagname, double value) {
  return value > 0 && value < 1.0;
}
DEFINE_validator(total_rw_mem_ratio, &validate_total_rw_mem_ratio);

// ==================== FileSystem Options ====================
DEFINE_OPTION(ro, bool, false, "Run ossfs2 in read-only mode",
              kFileSystemOptions, false, false, kModeAll);

DEFINE_OPTION(uid, uint64, 0, "Owner user UID", kFileSystemOptions, false,
              false, kModeAll);
static bool validate_gid_uid(const char *flagname, uint64_t value) {
  return value >= 0 && value <= std::numeric_limits<uint32_t>::max();
}
DEFINE_validator(uid, &validate_gid_uid);

DEFINE_OPTION(gid, uint64, 0, "Owner group GID", kFileSystemOptions, false,
              false, kModeAll);
DEFINE_validator(gid, &validate_gid_uid);

DEFINE_OPTION(dir_mode, string, "0777", "Directory permissions(octal format)",
              kFileSystemOptions, false, false, kModeAll);
static bool validate_mode(const char *flagname, const std::string &value) {
  bool flag = true;
  if (value.size() != 4) {
    flag = false;
  } else if (value.size() == 4 && value[0] != '0') {
    flag = false;
  } else {
    for (auto &ch : value) {
      if (ch >= '8' || ch < '0') {
        flag = false;
        break;
      }
    }
  }
  return flag;
}
DEFINE_validator(dir_mode, &validate_mode);

DEFINE_OPTION(file_mode, string, "0777", "File permissions(octal format)",
              kFileSystemOptions, false, false, kModeAll);
DEFINE_validator(file_mode, &validate_mode);

DEFINE_OPTION(fuse_threads, int32, 128, "The number of FUSE worker threads",
              kFileSystemOptions, false, true, kModeAll);
static bool validate_fuse_threads(const char *flagname, int32_t value) {
  return value >= 1 && value <= 1024;
}
DEFINE_validator(fuse_threads, &validate_fuse_threads);

DEFINE_OPTION(fuse_clone_fd, bool, true,
              "Use per-worker cloned /dev/fuse fds (FUSE_DEV_IOC_CLONE) via "
              "libfuse multi-threaded loop to reduce single-queue lock contention",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_OPTION(fuse_splice_write, bool, true,
              "Enable FUSE_CAP_SPLICE_WRITE so FUSE_BUF_IS_FD backing-cache "
              "reads splice zero-copy into /dev/fuse",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_OPTION(fuse_explicit_inval_data, bool, false,
              "Enable FUSE_CAP_EXPLICIT_INVAL_DATA and clear "
              "FUSE_CAP_AUTO_INVAL_DATA (auto-enabled in CloudDrive mode when "
              "change_poll_interval_sec > 0)",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_OPTION(fuse_parallel_direct_writes, bool, true,
              "Set FOPEN_PARALLEL_DIRECT_WRITES on direct_io file handles to "
              "allow concurrent direct writes on the same file",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_OPTION(fuse_max_background, uint32, 256,
              "Maximum number of pending FUSE background requests (readahead "
              "and async direct I/O)",
              kFileSystemOptions, false, true, kModeAll);
static bool validate_fuse_max_background(const char *flagname, uint32_t value) {
  return value >= 16 && value <= 4096;
}
DEFINE_validator(fuse_max_background, &validate_fuse_max_background);

DEFINE_OPTION(fuse_congestion_threshold, uint32, 0,
              "FUSE kernel congestion threshold (0 = auto 75% of "
              "fuse_max_background)",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_OPTION(fuse_max_readahead, uint32, 64U * 1024U * 1024U,
              "Maximum FUSE kernel readahead size in bytes",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_OPTION(fuse_max_write, uint32, 1024U * 1024U,
              "Maximum FUSE single write request size in bytes (128KiB..4MiB)",
              kFileSystemOptions, false, true, kModeAll);
static bool validate_fuse_max_write(const char *flagname, uint32_t value) {
  return value >= 128U * 1024U && value <= 4U * 1024U * 1024U;
}
DEFINE_validator(fuse_max_write, &validate_fuse_max_write);

DEFINE_OPTION(fuse_passthrough, bool, true,
              "Negotiate FUSE_CAP_PASSTHROUGH (Linux 6.9+ & libfuse 3.17+) to "
              "route reads on fully cached read-only files directly to the "
              "local backing cache fd without /dev/fuse round-trips "
              "(auto-disabled when --writeback_cache=true)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(fuse_passthrough_write, bool, false,
              "Enable Linux 6.9+ FUSE_PASSTHROUGH on newly created or "
              "truncated staging write files so writes land directly in the "
              "local staging fd via kernel page cache and upload on "
              "flush/close (requires --fuse_passthrough=true and "
              "--writeback_cache=false)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(fuse_no_open, bool, false,
              "Negotiate FUSE_CAP_NO_OPEN_SUPPORT on read-only mounts (--ro) "
              "to skip FUSE_OPEN/FLUSH/RELEASE round-trips for stateless "
              "small-file scans (disables FUSE_PASSTHROUGH when active)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(fuse_no_opendir, bool, false,
              "Negotiate FUSE_CAP_NO_OPENDIR_SUPPORT on read-only mounts "
              "(--ro) to skip FUSE_OPENDIR/RELEASEDIR round-trips while "
              "letting the kernel cache directory entries automatically "
              "(FOPEN_CACHE_DIR | FOPEN_KEEP_CACHE)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(fuse_io_uring, string, "auto",
              "FUSE-over-io_uring transport mode (Linux 6.14+ & libfuse 3.18+): "
              "off, auto (enable when /sys/module/fuse/parameters/enable_uring "
              "is active), or on",
              kFileSystemOptions, false, true, kModeAll);
static bool validate_fuse_io_uring(const char *flagname,
                                   const std::string &value) {
  return value == "off" || value == "auto" || value == "on";
}
DEFINE_validator(fuse_io_uring, &validate_fuse_io_uring);

DEFINE_OPTION(fuse_io_uring_q_depth, uint32, 16,
              "Queue depth per CPU ring for FUSE-over-io_uring (1..1024)",
              kFileSystemOptions, false, true, kModeAll);
static bool validate_fuse_io_uring_q_depth(const char *flagname,
                                           uint32_t value) {
  return value >= 1 && value <= 1024;
}
DEFINE_validator(fuse_io_uring_q_depth, &validate_fuse_io_uring_q_depth);

DEFINE_OPTION(fuse_io_uring_async_workers, int32, -1,
              "Async slow-path worker threads for FUSE-over-io_uring "
              "(-1 = auto clamp(fuse_threads, 4, 32), 0 = disable offload and "
              "run inline on ring threads, 1..256 = explicit count)",
              kFileSystemOptions, false, true, kModeAll);
static bool validate_fuse_io_uring_async_workers(const char *flagname,
                                                 int32_t value) {
  return value >= -1 && value <= 256;
}
DEFINE_validator(fuse_io_uring_async_workers,
                 &validate_fuse_io_uring_async_workers);

DEFINE_OPTION(fuse_io_uring_bufpool, string, "auto",
              "FUSE-over-io_uring kernel-managed fixed buffer pool mode "
              "(Linux 7.3+ & libfuse 3.19+): off, auto (enable when both "
              "libfuse and kernel advertise FUSE_CAP_IO_URING_BUFPOOL), or on",
              kFileSystemOptions, false, true, kModeAll);
static bool validate_fuse_io_uring_bufpool(const char *flagname,
                                           const std::string &value) {
  return value == "off" || value == "auto" || value == "on";
}
DEFINE_validator(fuse_io_uring_bufpool, &validate_fuse_io_uring_bufpool);

DEFINE_OPTION(fuse_no_interrupt, bool, false,
              "Set libfuse 3.19+ FUSE_CONN_FLAG_NO_INTERRUPT to skip per-"
              "request global interrupt-list mutex tracking on /dev/fuse "
              "mounts (recommended for non-interactive AI training workloads)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(fuse_direct_io_allow_mmap, bool, true,
              "Negotiate FUSE_CAP_DIRECT_IO_ALLOW_MMAP (Linux 6.2+) so mmap() "
              "remains supported when --direct_io=true is enabled",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(fuse_bdi_read_ahead_kb, int64, -1,
              "Linux kernel BDI /sys/class/bdi/<maj>:<min>/read_ahead_kb "
              "auto-tuning (-1 = auto min(max_readahead/1024, 4096) KiB, "
              "0 = leave kernel default 128 KiB, 1..65536 = explicit KiB)",
              kFileSystemOptions, false, true, kModeAll);
static bool validate_fuse_bdi_read_ahead_kb(const char *flagname,
                                            int64_t value) {
  return value >= -1 && value <= 65536;
}
DEFINE_validator(fuse_bdi_read_ahead_kb, &validate_fuse_bdi_read_ahead_kb);

DEFINE_OPTION(fuse_bdi_max_ratio, int32, -1,
              "Linux kernel BDI /sys/class/bdi/<maj>:<min>/max_ratio dirty "
              "page budget percentage (-1 = auto 25 when --writeback_cache=true, "
              "0..100 = explicit percentage)",
              kFileSystemOptions, false, true, kModeAll);
static bool validate_fuse_bdi_max_ratio(const char *flagname, int32_t value) {
  return value >= -1 && value <= 100;
}
DEFINE_validator(fuse_bdi_max_ratio, &validate_fuse_bdi_max_ratio);

DEFINE_OPTION(fuse_bdi_min_ratio, int32, -1,
              "Linux kernel BDI /sys/class/bdi/<maj>:<min>/min_ratio dirty "
              "page budget floor percentage (-1 = keep kernel default, "
              "0..100 = explicit percentage)",
              kFileSystemOptions, false, true, kModeAll);
static bool validate_fuse_bdi_min_ratio(const char *flagname, int32_t value) {
  return value >= -1 && value <= 100;
}
DEFINE_validator(fuse_bdi_min_ratio, &validate_fuse_bdi_min_ratio);

DEFINE_OPTION(fuse_bdi_strict_limit, int32, -1,
              "Linux kernel BDI /sys/class/bdi/<maj>:<min>/strict_limit "
              "(-1 = keep kernel default, 0 = disable, 1 = enable)",
              kFileSystemOptions, false, true, kModeAll);
static bool validate_fuse_bdi_strict_limit(const char *flagname,
                                           int32_t value) {
  return value >= -1 && value <= 1;
}
DEFINE_validator(fuse_bdi_strict_limit, &validate_fuse_bdi_strict_limit);

DEFINE_OPTION(fuse_atomic_o_trunc, bool, true,
              "Negotiate FUSE_CAP_ATOMIC_O_TRUNC to pass O_TRUNC directly in "
              "FUSE_OPEN instead of a separate FUSE_SETATTR(size=0) round-trip "
              "(auto-disabled when --writeback_cache=true)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(fuse_skip_access, bool, true,
              "Disable redundant FUSE_ACCESS callback in non-HDFS modes so "
              "access(2) is handled entirely in kernel VFS with zero upcalls",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(fuse_passthrough_backing_pool_size, uint32, 128,
              "Bounded LRU cache size for retaining idle read-only "
              "FUSE_PASSTHROUGH kernel backing_ids across close/re-open "
              "(0 = disable pooling, max 4096)",
              kFileSystemOptions, false, true, kModeAll);
static bool validate_fuse_pt_pool_size(const char *flagname, uint32_t value) {
  return value <= 4096;
}
DEFINE_validator(fuse_passthrough_backing_pool_size,
                 &validate_fuse_pt_pool_size);

DEFINE_OPTION(fuse_notify_store, bool, false,
              "Proactively inject prefetched data into the Linux kernel page "
              "cache via FUSE_NOTIFY_STORE (opt-in; helpful for non-passthrough "
              "or compressed/encrypted reads)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(fuse_io_uring_sqpoll, bool, false,
              "Enable RFUSE-style SQPOLL polling hint for FUSE-over-io_uring "
              "when supported by libfuse/kernel (requires CAP_SYS_NICE/root)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(fuse_ignore_open_flags, bool, false,
              "BlobFuse2-style compatibility mode: strip unsupported O_DIRECT "
              "(under writeback_cache) or O_APPEND combinations on open()",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(fuse_io_uring_kmbuf, string, "auto",
              "FUSE-over-io_uring kmbuf zero-copy buffer mode (Linux 6.18+/7.x "
              "& libfuse 3.19+): off, auto, or on",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_validator(fuse_io_uring_kmbuf, &validate_fuse_io_uring_bufpool);

DEFINE_OPTION(fuse_iomap, string, "auto",
              "Forward FUSE_IOMAP extent-mapping data-plane mode (Linux 7.x+): "
              "off, auto, or on",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_validator(fuse_iomap, &validate_fuse_io_uring_bufpool);

DEFINE_OPTION(fuse_deny_names, string, "",
              "Optional comma-separated noisy filenames or prefix* patterns "
              "(e.g. \".DS_Store,Thumbs.db,._*\") short-circuited in lookup "
              "with -ENOENT via the FUSE-BPF/ExtFUSE-style metadata filter",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(fuse_slow_req_threshold_ms, uint64, 30000,
              "In-flight FUSE request hang watchdog alert threshold in ms "
              "(0 disables background hang alerts; default 30000)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(fuse_auto_resource_budget, bool, false,
              "Auto-size FUSE max_background and congestion_threshold from "
              "effective CPU quota (sched_getaffinity + cgroup v1/v2 cpu.max)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(qos_read_iops, uint64, 0,
              "Mountpoint QoS read IOPS limit (0 = unlimited)",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_OPTION(qos_read_bw_bps, uint64, 0,
              "Mountpoint QoS read bandwidth limit in bytes/sec (0 = unlimited)",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_OPTION(qos_write_iops, uint64, 0,
              "Mountpoint QoS write IOPS limit (0 = unlimited)",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_OPTION(qos_write_bw_bps, uint64, 0,
              "Mountpoint QoS write bandwidth limit in bytes/sec (0 = unlimited)",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_OPTION(qos_meta_read_iops, uint64, 0,
              "Mountpoint QoS metadata-read IOPS limit (0 = unlimited)",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_OPTION(qos_meta_write_iops, uint64, 0,
              "Mountpoint QoS metadata-write IOPS limit (0 = unlimited)",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_OPTION(qos_readdir_iops, uint64, 0,
              "Mountpoint QoS readdir IOPS limit (0 = unlimited)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(readdirplus, bool, true, "Enable FUSE readdirplus optimization",
              kFileSystemOptions, false, false, kModeAll);
DEFINE_OPTION(ignore_fsync, bool, true,
              "Ignore FUSE fsync requests. Defaults to false in random-write "
              "mode for correct POSIX semantics",
              kFileSystemOptions, false, false, kModeOss);
DEFINE_OPTION(allow_mark_dir_stale_recursively, bool, false,
              "Allow marking directory cache as stale recursively",
              kFileSystemOptions, true, true, kModeAll);
DEFINE_OPTION(allow_rename_dir, bool, true, "Allow renaming directories",
              kFileSystemOptions, true, true, kModeAll);
DEFINE_OPTION(rmdir_complete_empty_check, bool, false,
              "When enabled, rmdir also checks the remote for emptiness, "
              "not just the local cache",
              kFileSystemOptions, false, false, kModeAll);
DEFINE_OPTION(
    rename_dir_limit, uint64, 2000000,
    "The maximum number of entries during a single rename-dir operation",
    kFileSystemOptions, false, false, kModeOss);

DEFINE_OPTION(allow_other, bool, true,
              "Allow other users, including root, to access the filesystem",
              kFileSystemOptions, false, false, kModeAll);

DEFINE_OPTION(allow_root, bool, false,
              "Allow root user to access the filesystem when allow_other=false",
              kFileSystemOptions, false, false, kModeAll);

DEFINE_OPTION(default_permissions, bool, false,
              "Let kernel handle permission checks. In OSS mode this defaults "
              "to on when uid/gid/file_mode/dir_mode is set explicitly, and to "
              "off otherwise",
              kFileSystemOptions, false, false, kModeAll);

DEFINE_OPTION(seq_read_detect_count, int32, 3,
              "The number of sequential reads required to trigger prefetching",
              kFileSystemOptions, false, true, kModeOss);

DEFINE_OPTION(enable_symlink, bool, false, "Enable symlink support",
              kFileSystemOptions, false, false, kModeAll);
DEFINE_OPTION(enable_xattr, bool, false, "Enable xattr support",
              kFileSystemOptions, false, false, kModeHdfs);
DEFINE_OPTION(hdfs_set_owner_on_create, bool, false,
              "Explicitly set file owner after create/mkdir/mknod",
              kFileSystemOptions, false, false, kModeHdfs);
DEFINE_OPTION(direct_io, bool, false,
              "Bypass Linux kernel page cache (FOPEN_DIRECT_IO) on open/create "
              "to avoid double caching with local read/data caches",
              kFileSystemOptions, false, false, kModeAll);
DEFINE_OPTION(writeback_cache, bool, false,
              "Enable FUSE kernel writeback cache (FUSE_CAP_WRITEBACK_CACHE) "
              "to coalesce small sequential/random writes in kernel page cache",
              kFileSystemOptions, false, true, kModeAll);
DEFINE_OPTION(umask, string, "",
              "Optional octal file creation mask (e.g. 0022) applied on "
              "create/mkdir; empty disables explicit masking",
              kFileSystemOptions, false, false, kModeAll);
DEFINE_OPTION(mp_umask, string, "",
              "Optional octal mountpoint root directory umask override (e.g. 0022)",
              kFileSystemOptions, false, false, kModeAll);
DEFINE_OPTION(escape_permission, bool, false,
              "Bypass FUSE access() permission checks for shared container mounts",
              kFileSystemOptions, false, false, kModeAll);
DEFINE_OPTION(staging_write_through, bool, false,
              "Enable staging WRITE_THROUGH mode (periodic fdatasync + "
              "POSIX_FADV_DONTNEED to bound kernel PageCache growth)",
              kFileSystemOptions, false, false, kModeAll);
DEFINE_OPTION(staging_write_through_bytes, uint64, 4 * 1024 * 1024,
              "Flush/drop window size in bytes for --staging_write_through",
              kFileSystemOptions, false, false, kModeAll);

static bool validate_seq_read_detect_count(const char *flagname,
                                           int32_t value) {
  return value >= 0 && value <= 64;
}
DEFINE_validator(seq_read_detect_count, &validate_seq_read_detect_count);

// ==================== Oss Bucket Options ====================
DEFINE_OPTION(oss_endpoint, string, "", "OSS endpoint", kOssBucketOptions,
              false, false, kModeAll);

DEFINE_OPTION(oss_bucket, string, "", "OSS bucket name", kOssBucketOptions,
              false, false, kModeAll);

DEFINE_OPTION(oss_bucket_prefix, string, "", "OSS bucket prefix path",
              kOssBucketOptions, false, false, kModeAll);
DEFINE_OPTION(oss_bucket_prefix_url_encoded, bool, false,
              "Decode single-pass %HH URL-encoded sequences in --oss_bucket_prefix "
              "(rejecting malformed escapes and %00)",
              kOssBucketOptions, false, false, kModeAll);
DEFINE_OPTION(oss_region, string, "",
              "OSS region ID. Used with the OSS signature v4",
              kOssBucketOptions, false, false, kModeOss);
DEFINE_OPTION(auto_create_bucket, bool, false,
              "Auto create the bucket at mount time if it does not exist",
              kOssBucketOptions, false, false, kModeOss);
DEFINE_OPTION(agentic_bucket, string, "",
              "Agentic bucket name attached when auto creating the bucket",
              kOssBucketOptions, false, false, kModeOss);
DEFINE_OPTION(skip_check_bucket, bool, false,
              "Skip the mount-time bucket existence validation; bucket errors "
              "then surface on the first real I/O instead of failing the "
              "mount. Periodic credential revalidation is unaffected",
              kOssBucketOptions, false, false, kModeAll);

// ==================== Oss Credential Options ====================
static bool validate_optional_safe_key_option(const char * /*flagname*/,
                                              const std::string &value) {
  return value.empty() ||
         OssFileSystem::is_safe_sse_or_key_option_value(value);
}

DEFINE_OPTION(oss_access_key_id, string, "", "OSS access key ID",
              kOssCredentialsOptions, false, false, kModeAll);
DEFINE_validator(oss_access_key_id, &validate_optional_safe_key_option);
DEFINE_OPTION(oss_access_key_secret, string, "", "OSS access key secret",
              kOssCredentialsOptions, false, false, kModeAll);
DEFINE_validator(oss_access_key_secret, &validate_optional_safe_key_option);

DEFINE_OPTION(ram_role, string, "", "RAM role name", kOssCredentialsOptions,
              false, false, kModeOss);
DEFINE_validator(ram_role, &validate_optional_safe_key_option);

DEFINE_OPTION(credential_process, string, "",
              "External credential process command", kOssCredentialsOptions,
              false, false, kModeOss);

static bool validate_credential_process(const char *flagname,
                                        const std::string &value) {
  if (value.empty()) return true;

  // should be absolute path
  if (value[0] != '/') {
    return false;
  }

  // should not contain $, reject environment variables
  if (value.find('$') != std::string::npos) {
    return false;
  }

  return true;
}

DEFINE_validator(credential_process, &validate_credential_process);

DEFINE_OPTION(credential_refresh_interval, uint64, 0,
              "Credential refresh interval in seconds (0 means use default "
              "expiration-based strategy)",
              kOssCredentialsOptions, false, false, kModeOss);

static bool validate_credential_refresh_interval(const char *flagname,
                                                 uint64_t value) {
  // At most 1 day.
  return value <= 86400;
}

DEFINE_validator(credential_refresh_interval,
                 &validate_credential_refresh_interval);

DEFINE_OPTION(credential_refresh_backoff, bool, false,
              "Enable exponential backoff with jitter when credential "
              "refresh fails, and honor the Retry-After header on 429/503 "
              "responses",
              kOssCredentialsOptions, false, false, kModeOss);

DEFINE_OPTION(
    cloud_drive_config, string, "",
    "Path to cloud drive JSON config (OneDrive / Google Drive / Baidu Netdisk)",
    kOssCredentialsOptions, false, false, kModeAll);
DEFINE_validator(cloud_drive_config, &validate_optional_safe_key_option);

// ==================== Caching options ====================
DEFINE_OPTION(attr_timeout, uint64, 60, "Attribute cache timeout in seconds",
              kCachingOptions, false, false, kModeAll);
DEFINE_OPTION(negative_timeout, uint64, 0, "Negative cache timeout in seconds",
              kCachingOptions, false, false, kModeAll);

DEFINE_OPTION(fuse_attr_timeout, int64, -1,
              "FUSE attribute cache timeout in seconds. -1 means to set it the "
              "same as attr_timeout",
              kCachingOptions, false, true, kModeAll);
static bool validate_fuse_attr_timeout(const char *flagname, int64_t value) {
  return value == -1 || value >= 0;
}
DEFINE_validator(fuse_attr_timeout, &validate_fuse_attr_timeout);

DEFINE_OPTION(fuse_entry_timeout, int64, -1,
              "FUSE entry cache timeout in seconds. -1 means to set it the "
              "same as attr_timeout",
              kCachingOptions, false, true, kModeAll);
DEFINE_validator(fuse_entry_timeout, &validate_fuse_attr_timeout);

DEFINE_OPTION(kernel_readdir_cache_timeout, int64, 0,
              "Kernel readdir cache timeout in seconds. 0 means no cache",
              kCachingOptions, false, false, kModeAll);

DEFINE_OPTION(close_to_open, bool, false, "Enable close-to-open consistency",
              kCachingOptions, false, false, kModeAll);
DEFINE_OPTION(open_cache_sec, uint64, 0,
              "Short-TTL open cache in seconds (JuiceFS --open-cache style): "
              "skips redundant remote stat in open() when attr_time is fresher "
              "than open_cache_sec under close_to_open",
              kCachingOptions, false, false, kModeAll);

DEFINE_OPTION(inode_cache_eviction_threshold, uint64, 0,
              "Inode cache eviction threshold. 0 means no eviction",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(inode_cache_eviction_interval_ms, uint64, 30000,
              "Inode cache eviction interval in milliseconds", kCachingOptions,
              false, true, kModeAll);
DEFINE_OPTION(async_task_limit, uint32, 1000, "Maximum number of async tasks",
              kCachingOptions, true, true, kModeAll);
static bool validate_async_task_limit(const char *flagname, uint32_t value) {
  return value <= 1024 && value >= 1;
}
DEFINE_validator(async_task_limit, &validate_async_task_limit);

DEFINE_OPTION(max_inode_cache_count, uint64, 0,
              "Maximum number of cached inodes", kCachingOptions, true, true,
              kModeAll);

// oss_negative_cache_timeout should be smaller than attr_timeout
DEFINE_OPTION(oss_negative_cache_timeout, uint64, 0,
              "OSS negative cache timeout in seconds", kCachingOptions, false,
              false, kModeAll);
// 10000 entries cost at most about 20 MiB (assume fullpath's length is 1023)
DEFINE_OPTION(oss_negative_cache_size, uint64, 10000,
              "The maximum number of entries in the OSS negative cache",
              kCachingOptions, false, false, kModeAll);

DEFINE_OPTION(cache_type, string, "standard",
              "Cache type. Valid values: standard, fh, disk", kCachingOptions,
              true, true, kModeAll);
static bool validate_cache_type(const char *flagname,
                                const std::string &value) {
  return value == "standard" || value == "fh" || value == "disk";
}
DEFINE_validator(cache_type, &validate_cache_type);

DEFINE_OPTION(
    memory_data_cache_size, string, "0",
    "Memory data cache size. This mode is Optimized for AI model loading. It "
    "speeds up file reads via concurrent access from multiple file "
    "descriptors. NOTICE: Currently cache is released once all file "
    "descriptors are closed",
    kCachingOptions, false, false, kModeOss);

DEFINE_validator(memory_data_cache_size, &validate_bytes_string);

DEFINE_OPTION(share_fd_read_buffer, bool, true, "Enable shared fd read buffer",
              kCachingOptions, true, true, kModeOss);

DEFINE_OPTION(
    disk_data_cache_dir, string, "",
    "The directory for disk data cache. NOTICE: Directory must be empty",
    kCachingOptions, false, false, kModeOss);

DEFINE_OPTION(disk_data_cache_size, string, "0",
              "The capacity for disk data cache. Value should be aligned "
              "to GiB",
              kCachingOptions, false, false, kModeOss);
static bool validate_disk_data_cache_size(const char *flagname,
                                          const std::string &value) {
  auto size = parse_bytes_string(value);
  if (!size.has_value()) return false;
  return size.value() % (1ULL << 30) == 0;
}
DEFINE_validator(disk_data_cache_size, &validate_disk_data_cache_size);

DEFINE_OPTION(disk_data_cache_io_engine, string, "psync",
              "IO engine for disk data cache: libaio or psync", kCachingOptions,
              false, false, kModeOss);
static bool validate_disk_data_cache_io_engine(const char *flagname,
                                               const std::string &value) {
  return value == "libaio" || value == "psync";
}
DEFINE_validator(disk_data_cache_io_engine,
                 &validate_disk_data_cache_io_engine);

DEFINE_OPTION(libaio_vcpu_count, int32, 4,
              "Experimental: the number of background vCPUs for disk data "
              "cache, only effective with the libaio io engine",
              kCachingOptions, true, true, kModeOss);
static bool validate_libaio_vcpu_count(const char *flagname, int32_t value) {
  return value >= 1 && value <= 64;
}
DEFINE_validator(libaio_vcpu_count, &validate_libaio_vcpu_count);

DEFINE_OPTION(disk_available_space, string, "1G",
              "Available space threshold for disk (default 1G)",
              kCachingOptions, true, true, kModeOss);
static bool validate_disk_available_space(const char *flagname,
                                          const std::string &value) {
  auto size = parse_bytes_string(value);
  return size.has_value() && size.value() > 0;
}
DEFINE_validator(disk_available_space, &validate_disk_available_space);

DEFINE_OPTION(disk_data_cache_max_file_size, string, "-1",
              "Maximum object size to cache in disk data cache. "
              "Objects larger than this size fall back to the memory cache. "
              "-1 means no limit",
              kCachingOptions, true, true, kModeOss);
DEFINE_validator(disk_data_cache_max_file_size, &validate_bytes_string);

DEFINE_OPTION(tiered_cache, bool, false,
              "Enable unified composable file cache pipeline "
              "(Local FS [mem & ssd/file] -> P2P FS -> Root FS -> Remote FS)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(tiered_cache_chain, string, "auto",
              "Declarative cache chain topology, e.g. 'auto', "
              "'local(mem,ssd)->p2p->root->remote', 'local(mem,ssd)->remote', "
              "'local(ssd)->remote', 'local->root->remote', 'p2p->root->remote'",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(tiered_cache_block_size, string, "1MiB",
              "Block size for unified file cache pipeline (4KiB..4MiB)",
              kCachingOptions, false, true, kModeAll);
DEFINE_validator(tiered_cache_block_size, &validate_bytes_string);
DEFINE_OPTION(shm_cache_enabled, bool, true,
              "Enable Local Mem (SHM) medium inside Local FS when "
              "--tiered_cache is active",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(shm_cache_dir, string, "/dev/shm/ossfs2_shm",
              "Directory root for POSIX SHM file cache segments",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(shm_cache_size, string, "256MiB",
              "Capacity of Local Mem (SHM) file cache",
              kCachingOptions, false, true, kModeAll);
DEFINE_validator(shm_cache_size, &validate_bytes_string);
DEFINE_OPTION(shm_cache_backend, string, "posix_shm",
              "Local Mem SHM backend: posix_shm (/dev/shm) or dram (anon mmap)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(shm_cache_evict_policy, string, "2q",
              "SHM eviction policy: 2q (default), lru, or fifo",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(shm_cache_read_only, bool, false,
              "Attach to an existing SHM instance in lock-free PROT_READ "
              "ShortCircuit mode (zero locks, zero SHM writes, SIGKILL-safe)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(shm_cgroup_auto_shrink, bool, false,
              "Auto-shrink SHM capacity and return empty segments to OS "
              "when container cgroup memory exceeds high watermark",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(shm_cgroup_high_watermark_pct, uint32, 85,
              "Cgroup memory usage watermark percentage triggering SHM auto-shrink",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(shm_cache_ttl_sec, uint32, 0,
              "Absolute TTL in seconds for SHM entries (0 = unlimited)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(shm_cache_idle_ttl_sec, uint32, 0,
              "Sliding idle TTL in seconds for SHM entries (0 = unlimited)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(shm_cache_reattach_wait_ms, uint64, 0,
              "Hot-upgrade flock wait timeout (ms) when reattaching SHM",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(shm_cache_scope_quota_bytes, uint64, 0,
              "Optional per-scope byte quota inside shared SHM (0 = off)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_enabled, bool, false,
              "Explicitly enable P2P FS (Agent) tier in tiered cache pipeline",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(root_fs_enabled, bool, false,
              "Explicitly enable Root FS client tier (can bypass P2P FS)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_listen_addr, string, "",
              "Optional host:port for P2P FS Agent peer-serving listener",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_root_addrs, string, "",
              "Comma-separated host:port addresses of Root FS servers",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_root_discovery_dns, string, "",
              "Dynamic Root FS discovery ('dns:host:port' or 'srv:_svc._tcp.dom')",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_auth_secret, string, "",
              "Optional shared HMAC-SHA256 / token secret for P2P Agent & Root",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_auth_require_hmac, bool, false,
              "Require HMAC-SHA256 timestamp+nonce signatures (reject legacy plaintext auth)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_tls_enabled, bool, false,
              "Enable OpenSSL 3.5 TLS/mTLS encryption for P2P Agent & Root RPCs",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_tls_cert, string, "",
              "PEM certificate file for P2P TLS server / mTLS client",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_tls_key, string, "",
              "PEM private key file for P2P TLS server / mTLS client",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_tls_ca, string, "",
              "PEM CA bundle verifying P2P TLS peers",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_tls_require_client_cert, bool, false,
              "Enforce mTLS client certificates on P2P listener",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_tls_insecure_skip_verify, bool, false,
              "Skip TLS peer certificate verification (dev/self-signed only)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_wire_compress, string, "auto",
              "Adaptive P2P wire compression: off | auto | lz4 | zstd",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_rdma_dev, string, "",
              "Optional RoCEv2 RDMA device ('auto' or 'mlx5_0') for P2P/Root "
              "one-sided RDMA_READ fast path (falls back to HTTP/1.1 if absent)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_rdma_qps, uint32, 8,
              "Number of concurrent RoCEv2 RC QPs pooled per peer for P2P/Root "
              "RDMA_READ (1..32, default 8)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_rdma_gid_idx, int32, -1,
              "Explicit RoCEv2 GID index override (-1 = auto-match TCP socket "
              "IPv4/IPv6 RoCEv2 GID)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_peer_soft_timeout_ms, uint64, 400,
              "Tighter per-RPC soft timeout (ms) when reading from a peer Agent "
              "(default 400)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_peer_hedge_delay_ms, uint64, 120,
              "Delay (ms) before firing a zero-thread parallel hedged read to "
              "Root if a peer Agent stalls (0 = disabled, default 120)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_peer_slow_consecutive_eject, uint32, 3,
              "Consecutive slow RPCs before surgically ejecting a gray-slow "
              "peer Agent into the blacklist (default 3)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_root_stripe_bytes, string, "256MiB",
              "Stripe size for HRW multi-Root distribution of large files "
              "(>=1GiB); 0 disables striping",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_advertise_addr, string, "",
              "Explicit routable IP:port advertised by P2P Agent to Root "
              "(empty = auto-detect routable IP when listening on 0.0.0.0/::)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_root_backup_file, string, "",
              "Optional local disk .rootlist snapshot file for DNS/file "
              "discovery fallback across restarts",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_root_prefix_groups, string, "",
              "Optional prefix-mux Root pools, e.g. "
              "'/models/=10.0.0.1:19700,10.0.0.2:19700;/data/=10.0.0.3:19700'",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_domain, string, "",
              "Optional VPC / AZ / tenant isolation domain for P2P tree "
              "redirects (peers only connect within matching domain)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(p2p_heartbeat_interval_sec, uint32, 0,
              "Periodic heartbeat interval (seconds) from P2P Agent to Root "
              "(0 = off on mount, 5s default on standalone p2p-agent)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(tiered_cache_parallel_fetch, uint32, 4,
              "Bounded concurrent block fetch workers for multi-block misses "
              "in TieredCachePipeline::read_range",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(tiered_cache_prefetch_ahead, uint32, 0,
              "Async sequential read-ahead blocks in TieredCachePipeline "
              "(0 = disabled)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_async_writeback, bool, true,
              "Offload L2 Local SSD backfill onto a bounded async write-behind "
              "queue when L1 SHM is active",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_admit_min_hits, uint32, 1,
              "Minimum access count before persisting L1 SHM blocks to L2 SSD "
              "(1 = always, 2 = 2Q revisit filter suppressing cold scans)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_backpressure_high_watermark_pct, uint32, 75,
              "Async SSD queue high-watermark pct above which 1-hit cold scan "
              "blocks skip L2 persistence (default 75)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(tiered_cache_adaptive_batch_prefetch, bool, true,
              "Automatically prefetch contiguous blocks via multi-block "
              "/p2p/v1/blocks batch RPC on sequential P2P/Root reads",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_cache_engine, string, "sparse_file",
              "L2 Local SSD cache engine: sparse_file (default, .meta bitmap + "
              "FD handoff), fiemap (zero-.meta FS_IOC_FIEMAP read-only cache), "
              "or chunk_block (dual-SuperBlock raw/file block engine)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_io_engine, string, "posix",
              "L2 Local SSD storage I/O engine: auto | posix | posix_direct | "
              "libaio | io_uring | spdk | memory",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_device_path, string, "",
              "Single backing file, raw NVMe block device (/dev/nvme0n1), or "
              "SPDK bdev URI (spdk:Nvme0n1) for chunk_block SSD cache engine",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_io_depth, uint32, 64,
              "I/O queue depth per queue for libaio / io_uring / SPDK backends",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_io_queues, uint32, 4,
              "Parallel ring/context pool width for libaio / io_uring backends",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_io_uring_sqpoll, bool, false,
              "Enable IORING_SETUP_SQPOLL kernel submission polling thread",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_io_uring_iopoll, bool, false,
              "Enable IORING_SETUP_IOPOLL NVMe completion polling (O_DIRECT)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_spdk_poll_mode, string, "hybrid",
              "SPDK reactor poll mode: hybrid (default) | polling | interrupt",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_spdk_reactors, uint32, 1,
              "Dedicated SPDK reactor threads per device shard (1..8, default 1)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_spdk_mem_mb, uint32, 512,
              "DPDK hugepage budget in MiB for SPDK runtime env (default 512)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_spdk_io_timeout_ms, uint64, 5000,
              "SPDK in-flight I/O watchdog timeout in ms (0 = off, default 5000)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_spdk_enable_wrr, bool, false,
              "Enable SPDK NVMe WRR / priority reactor lane isolation",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_admission_policy, string, "always",
              "L2 SSD cache admission policy: always | tinylfu | seq_cutoff",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_seq_cutoff_bytes, string, "4MiB",
              "Sequential scan admission cutoff threshold when --ssd_admission_policy=seq_cutoff",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_crc_mode, string, "always",
              "ChunkBlock read-path CRC32C verify mode: always | once_per_boot | off",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_high_priority_reserve_pct, uint32, 0,
              "Bounded ChunkBlock slot percentage reserved for high-priority metadata/footer reads (0..50)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_scope_quotas, string, "",
              "Optional per-scope SSD byte quotas (e.g. 'scopeA=1GiB;scopeB=512MiB')",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(shm_readonly_touch_addr, string, "",
              "Optional owner P2P/admin host:port or unix:<path> for throttled read-only SHM LRU touch notifications",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(host_metrics_shm, string, "",
              "Optional shared POSIX SHM file path for cross-process ShmMetricsAggregator Prometheus rollup",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_watermark_l1_pct, uint32, 75,
              "ChunkBlock L1 background reclaim watermark percentage (10..95)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_watermark_l2_pct, uint32, 90,
              "ChunkBlock L2 emergency synchronous eviction watermark pct",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_qos_fg_read_mbps, uint64, 0,
              "Optional foreground read bandwidth cap in MiB/s (0 = unlimited)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_qos_bg_write_mbps, uint64, 0,
              "Optional background writeback/GC bandwidth cap in MiB/s (0 = unlimited)",
              kCachingOptions, false, true, kModeAll);
DEFINE_OPTION(ssd_enable_discard, bool, false,
              "Issue FALLOC_FL_PUNCH_HOLE / BLKDISCARD / SPDK unmap on evicted slots",
              kCachingOptions, false, true, kModeAll);

// ==================== Oss Client Options ====================
DEFINE_OPTION(upload_buffer_size, string, "8MiB", "Upload buffer size",
              kOssClientOptions, false, false, kModeOss);
static bool validate_upload_buffer_size(const char *flagname,
                                        const std::string &value) {
  auto size = parse_bytes_string(value);
  if (!size.has_value()) return false;
  return size.value() >= 1048576 && size.value() <= 5ULL * 1024 * 1024 * 1024;
}
DEFINE_validator(upload_buffer_size, &validate_upload_buffer_size);

DEFINE_OPTION(upload_concurrency, int32, 64, "Concurrency for multipart upload",
              kOssClientOptions, false, false, kModeOss);
static bool validate_upload_concurrency(const char *flagname, int32_t value) {
  return value >= 1 && value <= 1024;
}
DEFINE_validator(upload_concurrency, &validate_upload_concurrency);

DEFINE_OPTION(upload_copy_concurrency, int32, 64,
              "Concurrency for multipart copy", kOssClientOptions, false, false,
              kModeOss);
DEFINE_validator(upload_copy_concurrency, &validate_upload_concurrency);

DEFINE_OPTION(prefetch_concurrency, int32, 256, "Global prefetch concurrency",
              kOssClientOptions, false, false, kModeOss);
static bool validate_prefetch_concurrency(const char *flagname, int32_t value) {
  return value >= 0 && value <= 4096;
}
DEFINE_validator(prefetch_concurrency, &validate_prefetch_concurrency);

DEFINE_OPTION(prefetch_concurrency_per_file, int32, 64,
              "Prefetch concurrency per file", kOssClientOptions, false, false,
              kModeOss);
static bool validate_prefetch_concurrency_per_file(const char *flagname,
                                                   int32_t value) {
  return value >= 1 && value <= 4096;
}
DEFINE_validator(prefetch_concurrency_per_file,
                 &validate_prefetch_concurrency_per_file);

DEFINE_OPTION(prefetch_chunk_size, string, "8MiB",
              "Size of each Prefetch chunk", kOssClientOptions, false, false,
              kModeOss);
static bool validate_prefetch_chunk_size(const char *flagname,
                                         const std::string &value) {
  auto size = parse_bytes_string(value);
  if (!size.has_value()) return false;
  return size.value() >= 1048576 && size.value() <= 128ULL * 1024 * 1024;
}
DEFINE_validator(prefetch_chunk_size, &validate_prefetch_chunk_size);

DEFINE_OPTION(prefetch_chunks, int32, 0,
              "The total prefetch chunk count. 0 means "
              "auto(prefetch_concurrency * 3), -1 means unlimited",
              kOssClientOptions, false, false, kModeOss);
static bool validate_prefetch_chunks(const char *flagname, int32_t value) {
  return value >= -1;
}
DEFINE_validator(prefetch_chunks, &validate_prefetch_chunks);

DEFINE_OPTION(min_reserved_buffer_size_per_file, uint64, 1048576,
              "The minimum reserved buffer size per file", kOssClientOptions,
              false, true, kModeOss);
static bool validate_min_reserved_buffer_size_per_file(const char *flagname,
                                                       uint64_t value) {
  return value == 0 || value == 1048576;
}
DEFINE_validator(min_reserved_buffer_size_per_file,
                 &validate_min_reserved_buffer_size_per_file);

DEFINE_OPTION(enable_appendable_object, bool, false,
              "Using appendable object for upload with AppendObject API",
              kOssClientOptions, false, false, kModeOss);
DEFINE_OPTION(appendable_object_autoswitch_threshold, uint64, 0,
              "Threshold for automatically switching to appendable object",
              kOssClientOptions, false, false, kModeOss);
static bool validate_appendable_object_autoswitch_threshold(
    const char *flagname, uint64_t value) {
  return value >= 0 && value <= 5ULL * 1024 * 1024 * 1024;
}
DEFINE_validator(appendable_object_autoswitch_threshold,
                 &validate_appendable_object_autoswitch_threshold);

DEFINE_OPTION(temp_dir, string, "",
              "Local directory for staging files of disk-backed random write. "
              "Setting a non-empty path enables random-write mode. Empty "
              "disables the feature. Mutually exclusive with "
              "enable_appendable_object.",
              kFileSystemOptions, false, false, kModeOss);

DEFINE_OPTION(random_write_chunk_size, string, "2MiB",
              "Logical chunk size of the random-write context. "
              "Range [1 MiB, 256 MiB]",
              kFileSystemOptions, true, false, kModeOss);
static bool validate_random_write_chunk_size(const char *flagname,
                                             const std::string &value) {
  auto size = parse_bytes_string(value);
  if (!size.has_value()) return false;
  return size.value() >= 1048576 && size.value() <= 256ULL * 1024 * 1024;
}
DEFINE_validator(random_write_chunk_size, &validate_random_write_chunk_size);

DEFINE_OPTION(random_write_max_file_size, string, "100GiB",
              "Maximum logical size of a single file in random-write mode. "
              "Writes/truncates extending a file beyond this limit "
              "fail with EFBIG. Raise it for larger files; "
              "hard upper bound is the OSS multipart capacity (10000 parts "
              "x 5 GiB, about 48.8 TiB).",
              kFileSystemOptions, false, false, kModeOss);
static bool validate_random_write_max_file_size(const char *flagname,
                                                const std::string &value) {
  auto size = parse_bytes_string(value);
  if (!size.has_value()) return false;
  // [1 MiB, 10000 parts x 5 GiB OSS multipart capacity].
  return size.value() >= 1048576 && size.value() <= 53687091200000ULL;
}
DEFINE_validator(random_write_max_file_size,
                 &validate_random_write_max_file_size);

DEFINE_OPTION(temp_dir_free_bytes, string, "1GiB",
              "Free disk space to keep on the temp_dir filesystem. "
              "Minimum 64 MiB. When both temp_dir_free_bytes "
              "and temp_dir_free_percent are set, the larger reserved size "
              "wins.",
              kFileSystemOptions, false, false, kModeOss);
static bool validate_temp_dir_free_bytes(const char *flagname,
                                         const std::string &value) {
  auto size = parse_bytes_string(value);
  if (!size.has_value()) return false;
  return size.value() >= 64ULL * 1024 * 1024;  // 64 MiB minimum
}
DEFINE_validator(temp_dir_free_bytes, &validate_temp_dir_free_bytes);

DEFINE_OPTION(
    temp_dir_free_percent, uint32, 0,
    "Percentage (integer, 0-99) of the temp_dir filesystem's usable capacity "
    "to keep free. Default 0 (disabled). The effective ratio is "
    "temp_dir_free_percent / 100. When both temp_dir_free_bytes and "
    "temp_dir_free_percent are set, the larger reserved size wins.",
    kFileSystemOptions, false, false, kModeOss);
static bool validate_temp_dir_free_percent(const char *flagname,
                                           uint32_t value) {
  return value < 100;
}
DEFINE_validator(temp_dir_free_percent, &validate_temp_dir_free_percent);

DEFINE_OPTION(sync_upload, bool, true,
              "Synchronized uploading before file closing", kFileSystemOptions,
              true, false, kModeAll);

DEFINE_OPTION(enable_crc64, bool, true,
              "Enable CRC64 checksum verification when uploading files",
              kOssClientOptions, false, false, kModeOss);

DEFINE_OPTION(oss_vcpu_count, uint64, 8, "The number of OSS background vCPUs",
              kOssClientOptions, false, true, kModeOss);
static bool validate_oss_vcpu_count(const char *flagname, uint64_t value) {
  return value >= 1 && value <= 128;
}
DEFINE_validator(oss_vcpu_count, &validate_oss_vcpu_count);

DEFINE_OPTION(use_list_obj_v2, bool, true, "Use ListObject API v2",
              kOssClientOptions, true, true, kModeOss);
DEFINE_OPTION(
    max_list_ret_count, int32, 100,
    "The maximum number of the items returned by a single ListObject request",
    kOssClientOptions, true, true, kModeAll);
static bool validate_max_list_ret_count(const char *flagname, int32_t value) {
  return value >= 100 && value <= 1000;
}
DEFINE_validator(max_list_ret_count, &validate_max_list_ret_count);

DEFINE_OPTION(oss_request_timeout_ms, uint64, 60000,
              "OSS request timeout in milliseconds", kOssClientOptions, false,
              false, kModeOss);
static bool validate_oss_request_timeout_ms(const char *flagname,
                                            uint64_t value) {
  // [1s, 900s]
  return value >= 1000 && value <= 900000;
}
DEFINE_validator(oss_request_timeout_ms, &validate_oss_request_timeout_ms);

DEFINE_OPTION(oss_max_idle_timeout_ms, uint64, 0,
              "Max idle time in milliseconds before a pooled OSS connection "
              "is closed by the client. 0 (default) keeps idle connections "
              "until the peer closes them",
              kOssClientOptions, false, false, kModeOss);
static bool validate_oss_max_idle_timeout_ms(const char *flagname,
                                             uint64_t value) {
  // 0 (disabled) or [1s, 1h]
  return value == 0 || (value >= 1000 && value <= 3600000);
}
DEFINE_validator(oss_max_idle_timeout_ms, &validate_oss_max_idle_timeout_ms);

DEFINE_OPTION(oss_request_max_retries, int32, 2,
              "Maximum number of retries after the initial attempt for OSS "
              "requests (total attempts = oss_request_max_retries + 1)",
              kOssClientOptions, false, false, kModeOss);
static bool validate_oss_request_max_retries(const char *flagname,
                                             int32_t value) {
  return value >= 0 && value <= 10;
}
DEFINE_validator(oss_request_max_retries, &validate_oss_request_max_retries);

DEFINE_OPTION(oss_qps_limit_retry_timeout_ms, uint64, 0,
              "Total retry time in milliseconds for OSS QPS-limit "
              "(QpsLimitExceeded) errors. 0 (default) falls back to "
              "oss_request_timeout_ms. A single backoff sleep is capped "
              "at 20 seconds",
              kOssClientOptions, false, false, kModeOss);
static bool validate_oss_qps_limit_retry_timeout_ms(const char *flagname,
                                                    uint64_t value) {
  // 0 (follow request timeout) or [1s, 7d]. The 7-day ceiling is a sanity
  // bound no real workload should hit; long budgets are a customer choice.
  return value == 0 || (value >= 1000 && value <= 7ULL * 24 * 3600 * 1000);
}
DEFINE_validator(oss_qps_limit_retry_timeout_ms,
                 &validate_oss_qps_limit_retry_timeout_ms);

DEFINE_OPTION(
    oss_additional_headers, string, "",
    "Additional headers for all OSS requests as semicolon-separated "
    "name=base64(value) pairs. Every value must use standard Base64; an empty "
    "value is allowed. Names are case-insensitive; spaces or tabs around names "
    "and encoded values are trimmed. Values are decoded before sending; "
    "decoded CR, LF and NUL are rejected. No URL encoding or decoding is "
    "performed",
    kOssClientOptions, false, false, kModeOss);
static bool validate_oss_additional_headers(const char *flagname,
                                            const std::string &value) {
  std::vector<std::pair<std::string, std::string>> headers;
  return parse_oss_additional_headers(value, &headers);
}
DEFINE_validator(oss_additional_headers, &validate_oss_additional_headers);

DEFINE_OPTION(
    oss_hdfs_client_options, string, "",
    "Comma-separated JindoSDK client options as key=value pairs. "
    "Use sdk.config.file=/path to load options from a properties file.",
    kOssClientOptions, false, false, kModeHdfs);
static bool validate_oss_hdfs_client_options(const char *flagname,
                                             const std::string &value) {
  if (value.empty()) return true;
  for (auto token : split_string(value, ",")) {
    if (token.empty()) continue;
    auto eq = token.find('=');
    if (eq == std::string_view::npos || eq == 0) {
      std::string safe_tok = redact_mount_options(token);
      fprintf(stderr, "invalid %s token: '%s', expected key=value format\n",
              flagname, safe_tok.c_str());
      return false;
    }
  }
  return true;
}
DEFINE_validator(oss_hdfs_client_options, &validate_oss_hdfs_client_options);

DEFINE_OPTION(bind_ips, string, "",
              "Comma-separated list of IPs to bind(e.g. 127.0.0.1,127.0.0.2)",
              kOssClientOptions, false, false, kModeOss);
DEFINE_OPTION(enable_ipv6, bool, true,
              "Allow IPv6 addresses when resolving the endpoint and proxy "
              "host. Set false to connect over IPv4 only",
              kOssClientOptions, false, false, kModeOss);
DEFINE_OPTION(path_style, bool, false,
              "Use path-style requests http(s)://endpoint/bucket/object "
              "instead of the virtual-hosted style "
              "http(s)://bucket.endpoint/object",
              kOssClientOptions, false, false, kModeOss);
DEFINE_OPTION(set_mime_for_rename_dst, bool, false,
              "Set MIME type for rename-object requests", kOssClientOptions,
              true, true, kModeOss);
DEFINE_OPTION(use_auth_cache, bool, false, "Use OSS authentication cache",
              kOssClientOptions, true, true, kModeOss);

DEFINE_OPTION(rename_dir_concurrency, int32, 128,
              "Concurrency for directory rename operations", kOssClientOptions,
              true, true, kModeOss);
static bool validate_rename_dir_concurrency(const char *flagname,
                                            int32_t value) {
  return value >= 1 && value <= 1024;
}
DEFINE_validator(rename_dir_concurrency, &validate_rename_dir_concurrency);

DEFINE_OPTION(enable_transmission_control, bool, true,
              "Enable network transmission control", kOssClientOptions, false,
              true, kModeOss);
DEFINE_OPTION(tc_max_latency_threshold_us, uint64, 5000000,
              "Maximum allowed latency threshold for transmission control in "
              "microseconds",
              kOssClientOptions, false, true, kModeOss);

DEFINE_OPTION(http_proxy, string, "", "The HTTP proxy to use",
              kOssClientOptions, true, true, kModeOss);

// ==================== Logging options ====================
DEFINE_OPTION(log_dir, string, "/tmp/ossfs2/", "The directory for log files",
              kLoggingOptions, false, false, kModeAll);
DEFINE_OPTION(log_level, string, "info",
              "The log level. Valid values: debug, info, warn, error",
              kLoggingOptions, false, false, kModeAll);
static bool validate_log_level(const char *flagname,
                               const std::string &value) {
  std::string v = value;
  std::transform(v.begin(), v.end(), v.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return v == "debug" || v == "info" || v == "warn" || v == "warning" ||
         v == "error";
}
DEFINE_validator(log_level, &validate_log_level);
DEFINE_OPTION(log_file_max_size, uint64, 64 * 1024 * 1024,
              "Maximum size of a single log file", kLoggingOptions, false,
              false, kModeAll);
DEFINE_OPTION(log_file_max_count, uint64, 8,
              "The maximum count of log files to keep", kLoggingOptions, false,
              false, kModeAll);

// ==================== Advanced options ====================
DEFINE_OPTION(enable_photon_logs, bool, false, "Enable photon logs",
              kAdvancedOptions, true, true, kModeAll);
DEFINE_OPTION(skip_trim_options, bool, false, "Skip trim options",
              kAdvancedOptions, true, true, kModeAll);

DEFINE_OPTION(
    metrics_port, int32, 0,
    "HTTP server port number for metrics. 0 means not to start the HTTP server",
    kAdvancedOptions, true, true, kModeAll);
static bool validate_http_server_port(const char *flagname, int32_t value) {
  return value >= 0 && value <= 65535;
}
DEFINE_validator(metrics_port, &validate_http_server_port);

DEFINE_OPTION(metrics_ip, string, "127.0.0.1",
              "The IP address to expose the metrics server on",
              kAdvancedOptions, true, true, kModeAll);
DEFINE_OPTION(
    metrics_filter, string, "oss,internal",
    "Comma-separated metric categories to enable at startup (io,fs,oss,internal,all)",
    kAdvancedOptions, true, true, kModeAll);
DEFINE_OPTION(
    metrics_override_tags, string, "",
    "Optional static override tag value for BoundedAliasTagPolicy metric "
    "labels (bounds per-mount metric label cardinality)",
    kAdvancedOptions, false, true, kModeAll);
DEFINE_OPTION(
    metrics_disable_low_priority_histograms, bool, false,
    "Suppress low-priority metric histograms to reduce Prometheus scrape "
    "and hot-path overhead",
    kAdvancedOptions, false, true, kModeAll);
DEFINE_OPTION(
    metrics_detail_enabled, bool, true,
    "Enable white-box detail Prometheus metrics (set false for minimal scrapes)",
    kAdvancedOptions, false, true, kModeAll);
DEFINE_OPTION(
    quota_config, string, "/usr/local/share/ossfs2/profiles/quota.json",
    "Path to ResourceGuard multi-tier QuotaTable JSON configuration file",
    kAdvancedOptions, false, true, kModeAll);

DEFINE_OPTION(enable_test_signal_handler, bool, false,
              "Enable test signal handler for SIGUSR1", kAdvancedOptions, true,
              true, kModeAll);

DEFINE_OPTION(enable_admin_server, bool, true, "Enable admin server",
              kAdvancedOptions, true, true, kModeAll);

DEFINE_OPTION(fuse_device_fd, int32, -1,
              "Pre-opened FUSE device file descriptor for unprivileged "
              "launch. -1 means ossfs2 opens /dev/fuse itself",
              kAdvancedOptions, false, false, kModeAll);

DEFINE_OPTION(profile, string, "general",
              "Workload preset profile (general|ai-training|checkpoint|"
              "streaming|low-mem). Presets only apply to flags not explicitly "
              "set on the command line or config file",
              kFileSystemOptions, false, false, kModeAll);
static bool validate_profile(const char *flagname, const std::string &value) {
  return OssFileSystem::parse_workload_profile(value, nullptr);
}
DEFINE_validator(profile, &validate_profile);

DEFINE_OPTION(periodic_sync_interval_sec, uint64, 0,
              "Background interval in seconds for 3FS-style periodic flush of "
              "dirty open file handles (0 = disabled, max 3600)",
              kFileSystemOptions, false, false, kModeAll);
static bool validate_periodic_sync_interval_sec(const char *flagname,
                                                uint64_t value) {
  return value <= 3600;
}
DEFINE_validator(periodic_sync_interval_sec,
                 &validate_periodic_sync_interval_sec);

DEFINE_OPTION(upgrade_socket, string, "",
              "Unix domain socket path for smooth upgrade SCM_RIGHTS FD "
              "handoff (empty = auto /tmp/ossfs2_upgrade_<pid>.sock when "
              "admin server is enabled)",
              kAdvancedOptions, false, true, kModeAll);

DEFINE_OPTION(upgrade_state_file, string, "",
              "Internal state snapshot JSON file loaded by a newly spawned "
              "ossfs2 process during smooth upgrade handoff",
              kAdvancedOptions, true, true, kModeAll);

DEFINE_OPTION(upgrade_ready_fd, int32, -1,
              "Internal pipe fd signaled once a smooth-upgraded ossfs2 mount "
              "has restored state and entered the FUSE loop",
              kAdvancedOptions, true, true, kModeAll);

DEFINE_OPTION(upgrade_handoff_timeout_sec, uint64, 60,
              "Timeout in seconds for smooth upgrade SCM_RIGHTS handoff and "
              "new-process readiness handshake",
              kAdvancedOptions, false, true, kModeAll);

DEFINE_OPTION(vduse_dev, string, "",
              "P11-1 Linux 7.3+ kernel VDUSE Virtio-FS device name (e.g. "
              "ossfs_vduse0). When non-empty, mounts via kernel virtiofs + "
              "virtio_vdpa + /dev/vduse/<name> completely bypassing /dev/fuse",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(vduse_tag, string, "",
              "Virtio-FS mount tag exposed by --vduse_dev (defaults to "
              "--vduse_dev)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(vduse_queues, uint32, 1,
              "Number of Virtio-FS request queues for --vduse_dev (1..8)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(vduse_notify_queue, bool, false,
              "Advertise Virtio-FS Notification Queue (VIRTIO_FS_F_NOTIFICATION) "
              "on --vduse_dev for active host-to-guest cache invalidation",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(vhost_user_socket, string, "",
              "AF_UNIX socket path for QEMU / Cloud-Hypervisor / Kata "
              "vhost-user-fs backend (e.g. /run/ossfs2/vhost.sock). When "
              "non-empty, serves virtio-fs directly to guest VMs without "
              "/dev/fuse or host mountpoint",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(vhost_user_tag, string, "ossfs2",
              "Virtio-FS mount tag exposed over --vhost_user_socket "
              "(guest runs: mount -t virtiofs <tag> /mnt)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(vhost_user_queues, uint32, 2,
              "Number of Virtio-FS request queues for --vhost_user_socket "
              "(1..16; total vrings = 1 hiprio + [1 notify] + N request queues)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(vhost_user_notify_queue, bool, false,
              "Advertise Virtio-FS Notification Queue (VIRTIO_FS_F_NOTIFICATION) "
              "on --vhost_user_socket for active host-to-guest cache invalidation "
              "(requires VMM with VIRTIO_FS_F_NOTIFICATION support)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(vhost_user_notify_on_empty, bool, true,
              "Advertise VIRTIO_F_NOTIFY_ON_EMPTY on --vhost_user_socket to "
              "reduce spurious IRQ signals while preserving low tail latency",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(vhost_user_enable_qos, bool, true,
              "Enable vhost-user-fs in-flight request QoS limits (when true, "
              "0 auto-derives container-aware limits; set false for unlimited)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(enable_ebpf_fuse_metrics, bool, false,
              "Enable continuous daemon-mode NativeEbpfFuseCollector kprobe "
              "latency telemetry export on /metrics (requires CAP_BPF/root)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(vhost_user_mount_inflight_limit, uint64, 0,
              "Per-mount in-flight request QoS limit for --vhost_user_socket "
              "(0 = auto-derive when QoS enabled; set --vhost_user_enable_qos=false "
              "for unlimited; backpressures avail ring without starving "
              "control/flush opcodes)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(vhost_user_global_inflight_limit, uint64, 0,
              "Process-wide in-flight request QoS limit shared across all "
              "vhost-user-fs mounts (0 = auto-derive when QoS enabled; set "
              "--vhost_user_enable_qos=false for unlimited)",
              kFileSystemOptions, false, true, kModeAll);

DEFINE_OPTION(bandwidth_limit_mb, uint64, 0,
              "Global virtual-timeline BandwidthGovernor limit in MiB/s "
              "(throttles background prefetch only; foreground reads never "
              "sleep; 0 = unlimited)",
              kAdvancedOptions, false, true, kModeAll);

DEFINE_OPTION(s3_fast_fail_sec, uint64, 0,
              "RemoteFastFail circuit-breaker open window in seconds for S3 / "
              "CloudDrive mounts (0 = inherit config or disabled; e.g. 60)",
              kAdvancedOptions, false, true, kModeAll);

DEFINE_OPTION(node_table_mmap_path, string, "",
              "Optional path to crash-consistent MmapNodeTable backing file "
              "(WAL at <path>.wal) for live inode persistence and FUSE oplog "
              "deduplication",
              kAdvancedOptions, false, true, kModeAll);

DEFINE_OPTION(upgrade_archive_dir, string, "",
              "Optional snapshot directory archived/extracted via "
              "StreamingSnapshotArchive (.tar.gz) during smooth upgrade / "
              "downgrade handoff",
              kAdvancedOptions, false, true, kModeAll);

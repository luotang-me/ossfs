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

#include <gflags/gflags.h>

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

class OptionRegistrar;
class OptionsRegistry {
 public:
  enum OptionCategory {
    kGeneralOptions,
    kFileSystemOptions,
    kOssBucketOptions,
    kOssCredentialsOptions,
    kCachingOptions,
    kOssClientOptions,
    kLoggingOptions,
    kAdvancedOptions,
    kCount,
  };

  enum OptionMode : uint8_t {
    kModeOss = 1 << 0,
    kModeHdfs = 1 << 1,
    kModeAll = kModeOss | kModeHdfs,
  };

  static const std::string_view kCategoryNames[];

  struct OptionAttribute {
    std::string name;
    bool hidden = false;
    bool experimental = false;
    uint8_t modes = kModeAll;
  };

  using ContainerType =
      std::array<std::vector<OptionAttribute>, OptionCategory::kCount>;

  // not thread safe
  static const ContainerType &get_all_options() {
    return options_;
  }

  // Return names of options that do not apply to the current backend mode,
  // filtered by is_explicitly_set (e.g. non-default gflags values at mount).
  static std::vector<std::string> get_inapplicable_options(
      bool is_hdfs,
      const std::function<bool(std::string_view)> &is_explicitly_set);

  const static std::set<std::string> kSensitiveOptions;

 private:
  static ContainerType options_;

  friend class OptionRegistrar;
};

class OptionRegistrar {
 public:
  OptionRegistrar(const std::string &name,
                  OptionsRegistry::OptionCategory category, bool hidden = false,
                  bool experimental = false,
                  uint8_t modes = OptionsRegistry::kModeAll) {
    OptionsRegistry::options_[category].push_back(
        {name, hidden, experimental, modes});
  }
};

#define DEFINE_OPTION(name, type, default_value, help_string, category,      \
                      hidden, experimental, modes)                           \
  DEFINE_##type(name, default_value, help_string);                           \
  namespace {                                                                \
  static OptionRegistrar o_##name(#name,                                     \
                                  OptionsRegistry::OptionCategory::category, \
                                  hidden, experimental,                      \
                                  OptionsRegistry::OptionMode::modes);       \
  }

// ==================== General options ====================
DECLARE_bool(d);
DECLARE_bool(f);
DECLARE_bool(nonempty);
DECLARE_string(total_mem_limit);
DECLARE_string(memory_target);
DECLARE_string(numa_pinning);
DECLARE_double(total_rw_mem_ratio);

// ==================== FileSystem Options ====================
DECLARE_bool(ro);
DECLARE_uint64(uid);
DECLARE_uint64(gid);
DECLARE_string(dir_mode);
DECLARE_string(file_mode);
DECLARE_int32(fuse_threads);
DECLARE_bool(fuse_clone_fd);
DECLARE_bool(fuse_splice_write);
DECLARE_bool(fuse_explicit_inval_data);
DECLARE_bool(fuse_parallel_direct_writes);
DECLARE_uint32(fuse_max_background);
DECLARE_uint32(fuse_congestion_threshold);
DECLARE_uint32(fuse_max_readahead);
DECLARE_uint32(fuse_max_write);
DECLARE_bool(fuse_passthrough);
DECLARE_bool(fuse_passthrough_write);
DECLARE_bool(fuse_no_open);
DECLARE_bool(fuse_no_opendir);
DECLARE_string(fuse_io_uring);
DECLARE_uint32(fuse_io_uring_q_depth);
DECLARE_int32(fuse_io_uring_async_workers);
DECLARE_string(fuse_io_uring_bufpool);
DECLARE_bool(fuse_no_interrupt);
DECLARE_bool(fuse_direct_io_allow_mmap);
DECLARE_int64(fuse_bdi_read_ahead_kb);
DECLARE_int32(fuse_bdi_max_ratio);
DECLARE_int32(fuse_bdi_min_ratio);
DECLARE_int32(fuse_bdi_strict_limit);
DECLARE_bool(fuse_atomic_o_trunc);
DECLARE_bool(fuse_skip_access);
DECLARE_uint32(fuse_passthrough_backing_pool_size);
DECLARE_bool(fuse_notify_store);
DECLARE_bool(fuse_io_uring_sqpoll);
DECLARE_bool(fuse_ignore_open_flags);
DECLARE_string(fuse_io_uring_kmbuf);
DECLARE_string(fuse_iomap);
DECLARE_string(fuse_deny_names);
DECLARE_uint64(fuse_slow_req_threshold_ms);
DECLARE_bool(fuse_auto_resource_budget);
DECLARE_uint64(qos_read_iops);
DECLARE_uint64(qos_read_bw_bps);
DECLARE_uint64(qos_write_iops);
DECLARE_uint64(qos_write_bw_bps);
DECLARE_uint64(qos_meta_read_iops);
DECLARE_uint64(qos_meta_write_iops);
DECLARE_uint64(qos_readdir_iops);
DECLARE_bool(readdirplus);
DECLARE_bool(ignore_fsync);
DECLARE_bool(allow_mark_dir_stale_recursively);
DECLARE_bool(allow_rename_dir);
DECLARE_bool(rmdir_complete_empty_check);
DECLARE_uint64(rename_dir_limit);
DECLARE_bool(allow_other);
DECLARE_bool(allow_root);
DECLARE_bool(default_permissions);
DECLARE_int32(seq_read_detect_count);
DECLARE_bool(sync_upload);
DECLARE_bool(enable_symlink);
DECLARE_bool(enable_xattr);
DECLARE_bool(hdfs_set_owner_on_create);
DECLARE_bool(direct_io);
DECLARE_bool(writeback_cache);
DECLARE_string(umask);
DECLARE_string(mp_umask);
DECLARE_bool(escape_permission);
DECLARE_bool(staging_write_through);
DECLARE_uint64(staging_write_through_bytes);

// ==================== Oss Bucket Options ====================
DECLARE_string(oss_endpoint);
DECLARE_string(oss_bucket);
DECLARE_string(oss_bucket_prefix);
DECLARE_bool(oss_bucket_prefix_url_encoded);
DECLARE_string(oss_region);
DECLARE_bool(auto_create_bucket);
DECLARE_string(agentic_bucket);
DECLARE_bool(skip_check_bucket);

// ==================== Oss Credential Options ====================
DECLARE_string(oss_access_key_id);
DECLARE_string(oss_access_key_secret);
DECLARE_string(ram_role);
DECLARE_string(credential_process);
DECLARE_uint64(credential_refresh_interval);
DECLARE_bool(credential_refresh_backoff);
DECLARE_string(cloud_drive_config);

// ==================== Caching options ====================
DECLARE_uint64(attr_timeout);
DECLARE_uint64(negative_timeout);
DECLARE_int64(fuse_attr_timeout);
DECLARE_int64(fuse_entry_timeout);
DECLARE_int64(kernel_readdir_cache_timeout);
DECLARE_bool(close_to_open);
DECLARE_uint64(open_cache_sec);
DECLARE_uint64(inode_cache_eviction_threshold);
DECLARE_uint64(inode_cache_eviction_interval_ms);
DECLARE_uint64(max_inode_cache_count);
DECLARE_uint64(oss_negative_cache_timeout);
DECLARE_uint64(oss_negative_cache_size);
DECLARE_string(cache_type);
DECLARE_string(memory_data_cache_size);
DECLARE_bool(share_fd_read_buffer);
DECLARE_string(disk_data_cache_dir);
DECLARE_string(disk_data_cache_size);
DECLARE_string(disk_data_cache_io_engine);
DECLARE_string(disk_available_space);
DECLARE_string(disk_data_cache_max_file_size);
DECLARE_bool(tiered_cache);
DECLARE_string(tiered_cache_chain);
DECLARE_string(tiered_cache_block_size);
DECLARE_bool(shm_cache_enabled);
DECLARE_string(shm_cache_dir);
DECLARE_string(shm_cache_size);
DECLARE_string(shm_cache_backend);
DECLARE_string(shm_cache_evict_policy);
DECLARE_bool(shm_cache_read_only);
DECLARE_string(shm_readonly_touch_addr);
DECLARE_string(host_metrics_shm);
DECLARE_bool(shm_cgroup_auto_shrink);
DECLARE_uint32(shm_cgroup_high_watermark_pct);
DECLARE_uint32(shm_cache_ttl_sec);
DECLARE_uint32(shm_cache_idle_ttl_sec);
DECLARE_uint64(shm_cache_reattach_wait_ms);
DECLARE_uint64(shm_cache_scope_quota_bytes);
DECLARE_bool(p2p_enabled);
DECLARE_bool(root_fs_enabled);
DECLARE_string(p2p_listen_addr);
DECLARE_string(p2p_advertise_addr);
DECLARE_string(p2p_root_addrs);
DECLARE_string(p2p_root_discovery_dns);
DECLARE_string(p2p_root_backup_file);
DECLARE_string(p2p_root_prefix_groups);
DECLARE_string(p2p_domain);
DECLARE_string(p2p_auth_secret);
DECLARE_bool(p2p_auth_require_hmac);
DECLARE_bool(p2p_tls_enabled);
DECLARE_string(p2p_tls_cert);
DECLARE_string(p2p_tls_key);
DECLARE_string(p2p_tls_ca);
DECLARE_bool(p2p_tls_require_client_cert);
DECLARE_bool(p2p_tls_insecure_skip_verify);
DECLARE_string(p2p_wire_compress);
DECLARE_string(p2p_rdma_dev);
DECLARE_uint32(p2p_rdma_qps);
DECLARE_int32(p2p_rdma_gid_idx);
DECLARE_uint64(p2p_peer_soft_timeout_ms);
DECLARE_uint64(p2p_peer_hedge_delay_ms);
DECLARE_uint32(p2p_peer_slow_consecutive_eject);
DECLARE_string(p2p_root_stripe_bytes);
DECLARE_uint32(p2p_heartbeat_interval_sec);
DECLARE_uint32(tiered_cache_parallel_fetch);
DECLARE_uint32(tiered_cache_prefetch_ahead);
DECLARE_bool(ssd_async_writeback);
DECLARE_uint32(ssd_admit_min_hits);
DECLARE_uint32(ssd_backpressure_high_watermark_pct);
DECLARE_bool(tiered_cache_adaptive_batch_prefetch);
DECLARE_string(ssd_cache_engine);
DECLARE_string(ssd_io_engine);
DECLARE_string(ssd_device_path);
DECLARE_uint32(ssd_io_depth);
DECLARE_uint32(ssd_io_queues);
DECLARE_bool(ssd_io_uring_sqpoll);
DECLARE_bool(ssd_io_uring_iopoll);
DECLARE_string(ssd_spdk_poll_mode);
DECLARE_uint32(ssd_spdk_reactors);
DECLARE_uint32(ssd_spdk_mem_mb);
DECLARE_uint64(ssd_spdk_io_timeout_ms);
DECLARE_bool(ssd_spdk_enable_wrr);
DECLARE_string(ssd_admission_policy);
DECLARE_string(ssd_seq_cutoff_bytes);
DECLARE_string(ssd_crc_mode);
DECLARE_uint32(ssd_high_priority_reserve_pct);
DECLARE_string(ssd_scope_quotas);
DECLARE_uint32(ssd_watermark_l1_pct);
DECLARE_uint32(ssd_watermark_l2_pct);
DECLARE_uint64(ssd_qos_fg_read_mbps);
DECLARE_uint64(ssd_qos_bg_write_mbps);
DECLARE_bool(ssd_enable_discard);
DECLARE_int32(libaio_vcpu_count);
DECLARE_uint32(async_task_limit);

// ==================== Oss Client Options ====================
DECLARE_string(upload_buffer_size);
DECLARE_int32(upload_concurrency);
DECLARE_int32(upload_copy_concurrency);
DECLARE_int32(prefetch_concurrency);
DECLARE_int32(prefetch_concurrency_per_file);
DECLARE_string(prefetch_chunk_size);
DECLARE_int32(prefetch_chunks);
DECLARE_uint64(min_reserved_buffer_size_per_file);
DECLARE_bool(enable_appendable_object);
DECLARE_uint64(appendable_object_autoswitch_threshold);
DECLARE_string(temp_dir);
DECLARE_string(random_write_chunk_size);
DECLARE_string(random_write_max_file_size);
DECLARE_string(temp_dir_free_bytes);
DECLARE_uint32(temp_dir_free_percent);
DECLARE_bool(enable_crc64);
DECLARE_uint64(oss_vcpu_count);
DECLARE_bool(use_list_obj_v2);
DECLARE_int32(max_list_ret_count);
DECLARE_uint64(oss_request_timeout_ms);
DECLARE_uint64(oss_max_idle_timeout_ms);
DECLARE_int32(oss_request_max_retries);
DECLARE_string(oss_additional_headers);
DECLARE_uint64(oss_qps_limit_retry_timeout_ms);
DECLARE_string(oss_hdfs_client_options);
DECLARE_string(bind_ips);
DECLARE_bool(enable_ipv6);
DECLARE_bool(path_style);
DECLARE_bool(set_mime_for_rename_dst);
DECLARE_bool(use_auth_cache);
DECLARE_int32(rename_dir_concurrency);
DECLARE_bool(enable_transmission_control);
DECLARE_uint64(tc_max_latency_threshold_us);
DECLARE_string(http_proxy);

// ==================== Logging options ====================
DECLARE_string(log_dir);
DECLARE_string(log_level);
DECLARE_uint64(log_file_max_size);
DECLARE_uint64(log_file_max_count);

// ==================== Advanced options ====================
DECLARE_bool(enable_photon_logs);
DECLARE_bool(skip_trim_options);
DECLARE_int32(metrics_port);
DECLARE_string(metrics_ip);
DECLARE_string(metrics_filter);
DECLARE_string(metrics_override_tags);
DECLARE_bool(metrics_disable_low_priority_histograms);
DECLARE_bool(metrics_detail_enabled);
DECLARE_string(quota_config);
DECLARE_bool(enable_test_signal_handler);
DECLARE_bool(enable_admin_server);
DECLARE_int32(fuse_device_fd);
DECLARE_string(profile);
DECLARE_uint64(periodic_sync_interval_sec);
DECLARE_string(upgrade_socket);
DECLARE_string(upgrade_state_file);
DECLARE_int32(upgrade_ready_fd);
DECLARE_uint64(upgrade_handoff_timeout_sec);
DECLARE_string(vduse_dev);
DECLARE_string(vduse_tag);
DECLARE_uint32(vduse_queues);
DECLARE_bool(vduse_notify_queue);
DECLARE_string(vhost_user_socket);
DECLARE_string(vhost_user_tag);
DECLARE_uint32(vhost_user_queues);
DECLARE_bool(vhost_user_notify_queue);
DECLARE_bool(vhost_user_notify_on_empty);
DECLARE_bool(vhost_user_enable_qos);
DECLARE_bool(enable_ebpf_fuse_metrics);
DECLARE_uint64(vhost_user_mount_inflight_limit);
DECLARE_uint64(vhost_user_global_inflight_limit);
DECLARE_uint64(bandwidth_limit_mb);
DECLARE_uint64(s3_fast_fail_sec);
DECLARE_string(node_table_mmap_path);
DECLARE_string(upgrade_archive_dir);

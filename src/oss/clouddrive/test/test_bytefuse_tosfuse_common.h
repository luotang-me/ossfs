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
#include <dirent.h>
#include <fcntl.h>
#include <gtest/gtest.h>
#include <linux/falloc.h>
#include <linux/fuse.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <photon/photon.h>
#include <photon/thread/thread11.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "common/access_log.h"
#include "common/async_path_lock.h"
#include "common/bandwidth_governor.h"
#include "common/cgroup_mem.h"
#include "common/cpu_budget.h"
#include "common/diagnostic_log.h"
#include "common/disk_probe.h"
#include "common/ebpf_fuse_tracer.h"
#include "common/failpoint.h"
#include "common/fast_init_probe.h"
#include "common/fdstore_handoff.h"
#include "common/hazard_cred.h"
#include "common/idle_preupload.h"
#include "common/init_error.h"
#include "common/intrusive_mpsc.h"
#include "common/jemalloc_helper.h"
#include "common/live_config.h"
#include "common/mmap_flat_table.h"
#include "common/mount_manager.h"
#include "common/mount_record_store.h"
#include "common/mount_tracer.h"
#include "common/mountpoint_qos.h"
#include "common/numa_affinity.h"
#include "common/op_amplification.h"
#include "common/op_hang_monitor.h"
#include "common/ops_self_heal.h"
#include "common/persist_slot_table.h"
#include "common/pool_monitor.h"
#include "common/posix_acl_inherit.h"
#include "common/posix_lock_manager.h"
#include "common/prctl_guard.h"
#include "common/rdma_rc_transport.h"
#include "common/rdma_verbs_abi.h"
#include "common/remote_fast_fail.h"
#include "common/request_cpu_scope.h"
#include "common/s3_checksum.h"
#include "common/s3_sse.h"
#include "common/s3_zero_head.h"
#include "common/sharded_histogram.h"
#include "common/shared_keyed_executor.h"
#include "common/shared_staging_quota.h"
#include "common/staging_fs_guard.h"
#include "common/vduse_global_iotlb.h"
#include "common/vduse_virtiofs_server.h"
#include "common/vhost_user_fs_server.h"
#include "common/virtiofs_transport.h"
#include "credentials/creds_provider.h"
#include "fs/attr_cache.h"
#include "fs/dir.h"
#include "fs/dir_name_cache.h"
#include "fs/disk_cache.h"
#include "fs/file_writer.h"
#include "fs/hidden_namespace.h"
#include "fs/inode.h"
#include "fs/node_table_budget.h"
#include "fs/random_write_context.h"
#include "fs/smart_prefetch.h"
#include "fs/vduse_bridge.h"
#include "fs/xattr_cache.h"
#include "fuse_adapter_ll.h"
#include "fuse_passthrough.h"
#include "fuse_upgrade.h"
#include "fuse_uring_pool.h"
#include "metric/metric_tag_schema.h"
#include "metric/metrics_server.h"
#include "oss/clouddrive/cd_cache_bypass.h"
#include "oss/clouddrive/cd_hardlink.h"
#include "oss/clouddrive/cd_photon_http.h"
#include "oss/clouddrive/cd_id_cache.h"
#include "oss/clouddrive/cd_meta_writeback.h"
#include "oss/clouddrive/cd_oauth.h"
#include "oss/clouddrive/cd_peer_cache.h"
#include "oss/clouddrive/cd_rdma_http.h"
#include "oss/clouddrive/cd_read_cache.h"
#include "oss/clouddrive/cd_readdir_cache.h"
#include "oss/clouddrive/cd_rename_cap.h"
#include "oss/clouddrive/cd_s3.h"
#include "oss/clouddrive/cd_store.h"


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

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include "common/logger.h"

class FaultInjector;
extern std::unique_ptr<FaultInjector> g_fault_injector;

typedef enum {
  FI_Invalid,
  FI_Modify_Write_Buffer,
  FI_Lookup_Delay_After_Getting_Remote_attr,
  FI_OssError_Call_Failed,
  FI_OssError_Read_Partial,
  FI_OssError_5xx,
  FI_OssError_Qps_Limited,
  FI_Download_Failed_During_Merge_Remote_Data,
  FI_OssError_Call_Timeout,
  FI_Forget_Delay,
  FI_Readdir_list_Delay,
  FI_Data_Sync_Failed,
  FI_OssError_Failed_Without_Call,
  FI_First_Prefetch_Delay,
  FI_Readdir_Delay_After_Construct_Inodes,
  FI_Readdir_Delay_Before_Construct,
  FI_OssError_No_Crc64,
  FI_Readdir_Delay_Noplus,
  FI_Oss_Partial_Deletion,
  FI_Reverse_Invalidate_Inode_Forcefully,
  FI_Force_Flush_Dirty_Handle_Delay,
  FI_Lookup_Delay_Before_Getting_OSS_Response,
  FI_Lookup_Oss_Failure,
  FI_Complete_Multipart_Delay,
  FI_Oss_Missing_Object_Type,
  FI_Do_Refill_Range_Delay,
  FI_Do_Refill_Range_Delay_Before_Release,
  FI_DiskCache_Init_Failure,
  FI_DiskCache_Key_Collision,
  FI_HdfsOpen_WriterFail,
  FI_HdfsOpen_ReaderFail,
  FI_HdfsClose_WriterFail,
  FI_HdfsClose_IdleWriterFail,
  FI_HdfsClose_ReaderFail,
  FI_HdfsReaderRebuild_ReopenFail,
  FI_HdfsFdatasync_FlushFail,
  FI_HdfsPread_SeekFail,
  FI_HdfsPread_ReadFail,
  FI_HdfsWrite_SeekFail,
  FI_HdfsWrite_ShortWrite,
  FI_HdfsWriteBuf_ReadError,
  FI_Check_Bucket_List_Not_Found,
  FI_HdfsSymlink_BadTarget,
  FI_HdfsSymlink_EscapePath,
  FI_HdfsSymlink_SiblingPrefix,
  FI_HdfsRename_PreDeleteFail,
  FI_Hdfs_UserGroup_Mapping,
  FI_Hdfs_LoginUser_Override,
  FI_Pwrite_Staging_Short_Write,
  FI_Pwrite_Staging_Fail,
  FI_Modify_Staging_Data,
  FI_RandomWrite_Get_Chunk_Fail,
  FI_RandomWrite_Init_Multipart_Fail,
  FI_RandomWrite_Complete_Multipart_Fail,
  FI_RandomWrite_Copy_Part_No_Crc,
  FI_Upload_BodyWriter_Partial_Fail,
  FI_RandomWrite_Complete_Crc_Mismatch,
  FI_Count,
} FaultInjectionId;

#define ENABLE_TESTS() (unlikely(g_fault_injector != nullptr))

#define IS_FAULT_INJECTION_ENABLED(id)     \
  (unlikely(g_fault_injector != nullptr && \
            g_fault_injector->is_injection_enabled(id)))

#define FAULT_INJECTION(id, executor)        \
  if (unlikely(g_fault_injector != nullptr)) \
    g_fault_injector->fault_injection(id, executor);

static const std::string_view FaultInjectionName[] = {
    "FI_Invalid",
    "FI_Modify_Write_Buffer",
    "FI_Lookup_Delay_After_Getting_Remote_attr",
    "FI_OssError_Call_Failed",
    "FI_OssError_Read_Partial",
    "FI_OssError_5xx",
    "FI_OssError_Qps_Limited",
    "FI_Download_Failed_During_Merge_Remote_Data",
    "FI_OssError_Call_Timeout",
    "FI_Forget_Delay",
    "FI_Readdir_list_Delay",
    "FI_Data_Sync_Failed",
    "FI_OssError_Failed_Without_Call",
    "FI_First_Prefetch_Delay",
    "FI_Readdir_Delay_After_Construct_Inodes",
    "FI_Readdir_Delay_Before_Construct",
    "FI_OssError_No_Crc64",
    "FI_Readdir_Delay_Noplus",
    "FI_Oss_Partial_Deletion",
    "FI_Reverse_Invalidate_Inode_Forcefully",
    "FI_Force_Flush_Dirty_Handle_Delay",
    "FI_Lookup_Delay_Before_Getting_OSS_Response",
    "FI_Lookup_Oss_Failure",
    "FI_Complete_Multipart_Delay",
    "FI_Oss_Missing_Object_Type",
    "FI_Do_Refill_Range_Delay",
    "FI_Do_Refill_Range_Delay_Before_Release",
    "FI_DiskCache_Init_Failure",
    "FI_DiskCache_Key_Collision",
    "FI_HdfsOpen_WriterFail",
    "FI_HdfsOpen_ReaderFail",
    "FI_HdfsClose_WriterFail",
    "FI_HdfsClose_IdleWriterFail",
    "FI_HdfsClose_ReaderFail",
    "FI_HdfsReaderRebuild_ReopenFail",
    "FI_HdfsFdatasync_FlushFail",
    "FI_HdfsPread_SeekFail",
    "FI_HdfsPread_ReadFail",
    "FI_HdfsWrite_SeekFail",
    "FI_HdfsWrite_ShortWrite",
    "FI_HdfsWriteBuf_ReadError",
    "FI_Check_Bucket_List_Not_Found",
    "FI_HdfsSymlink_BadTarget",
    "FI_HdfsSymlink_EscapePath",
    "FI_HdfsSymlink_SiblingPrefix",
    "FI_HdfsRename_PreDeleteFail",
    "FI_Hdfs_UserGroup_Mapping",
    "FI_Hdfs_LoginUser_Override",
    "FI_Pwrite_Staging_Short_Write",
    "FI_Pwrite_Staging_Fail",
    "FI_Modify_Staging_Data",
    "FI_RandomWrite_Get_Chunk_Fail",
    "FI_RandomWrite_Init_Multipart_Fail",
    "FI_RandomWrite_Complete_Multipart_Fail",
    "FI_RandomWrite_Copy_Part_No_Crc",
    "FI_Upload_BodyWriter_Partial_Fail",
    "FI_RandomWrite_Complete_Crc_Mismatch",
};

static_assert(sizeof(FaultInjectionName) / sizeof(std::string_view) == FI_Count,
              "fault injection name size is wrong");

struct FaultInjection {
  FaultInjection(uint32_t rcount = std::numeric_limits<uint32_t>::max(),
                 uint32_t scount = 0)
      : run_count(rcount), skip_count(scount) {}

  uint32_t run_count;
  uint32_t skip_count;
  bool inject_hit = false;

  std::string to_string() const {
    return "run count " + std::to_string(run_count) + " skip count " +
           std::to_string(skip_count);
  }
};

class FaultInjector {
 public:
  bool is_injection_enabled(FaultInjectionId id) {
    std::lock_guard<std::mutex> l(lock_);
    return injection_map_.count(id) && injection_map_[id].run_count != 0;
  }

  void set_injection(FaultInjectionId id,
                     const FaultInjection &injection = FaultInjection{}) {
    LOG_INFO("inject fault ` with params `", FaultInjectionName[id],
             injection.to_string());
    std::lock_guard<std::mutex> l(lock_);
    injection_map_[id] = injection;
  }

  void clear_injection(FaultInjectionId id) {
    LOG_INFO("clear fault `", FaultInjectionName[id]);
    std::lock_guard<std::mutex> l(lock_);
    injection_map_.erase(id);
  }

  void clear_all_injections() {
    LOG_INFO("clear all faults");
    std::lock_guard<std::mutex> l(lock_);
    injection_map_.clear();
  }

  void fault_injection(FaultInjectionId id, std::function<void()> executor) {
    {
      std::lock_guard<std::mutex> l(lock_);
      auto iter = injection_map_.find(id);
      if (iter == injection_map_.end() || injection_map_[id].run_count == 0)
        return;

      LOG_INFO("inject fault hit ` with params `", FaultInjectionName[id],
               injection_map_[id].to_string());

      if (injection_map_[id].skip_count > 0) {
        injection_map_[id].skip_count--;
        return;
      }

      if (0 == --injection_map_[id].run_count) injection_map_.erase(id);
    }

    executor();
  }

 private:
  std::mutex lock_;
  std::unordered_map<int, FaultInjection> injection_map_;
};

// ==================== Descriptor-Based Dynamic Fault Registry ================
//
// Runtime-controllable named fault injection framework (inspired by UniStore
// FaultInjectManager / DEFINE_FAULT):
//   - Zero-cost fast path when no rules are active (single relaxed atomic load
//     on `active_rule_count_`).
//   - Rules control `probability` [0.0, 1.0], `expire_at_ms` (steady_clock),
//     `max_trigger_count`, and optional `delay_us` jitter; concrete failure
//     actions stay explicit at the call site.
//   - Exposes JSON inspection & remote admin commands (`fault-list`,
//     `fault-apply`, `fault-disable`, `fault-disable-all`) plus RAII
//     `ScopedFaultRule` for deterministic unit/Onebox tests.
namespace OssFileSystem {

struct DynamicFaultDesc {
  std::string name;
  std::string module;
  std::string description;
  bool may_io_jitter = false;
};

struct DynamicFaultRule {
  double probability = 1.0;          // 0.0 .. 1.0
  uint64_t duration_ms = 0;          // 0 = no expiration (relative to apply)
  uint64_t expire_at_ms = 0;         // Absolute steady_clock ms (0 = none)
  uint64_t max_trigger_count = 0;    // 0 = unlimited
  uint64_t delay_us = 0;             // Optional sleep/jitter before returning true
  uint64_t trigger_count_current = 0;
  bool enabled = false;
};

class DynamicFaultRegistry {
 public:
  static DynamicFaultRegistry &global();

  void register_descriptor(DynamicFaultDesc desc);

  // Installs or updates a runtime rule on `name`. Returns 0 on success or
  // -ENOENT when `strict_registered=true` and `name` is unregistered.
  int apply_rule(const std::string &name, DynamicFaultRule rule,
                 bool strict_registered = false);
  bool disable(const std::string &name);
  void disable_all();

  bool has_active_rules() const {
    return active_rules_.load(std::memory_order_relaxed) > 0;
  }

  // Hot-path evaluation: returns true when fault `name` triggers (optionally
  // sleeping `delay_us` if configured).
  bool should_trigger(std::string_view name, uint64_t now_override_ms = 0);

  bool get_rule(const std::string &name, DynamicFaultRule *out) const;
  std::string list_json() const;

  // Admin dispatcher:
  //   fault-list
  //   fault-apply <name> [prob=1.0] [duration_ms=0] [max=0] [delay_us=0]
  //   fault-disable <name>
  //   fault-disable-all
  std::string handle_admin_command(std::string_view action,
                                   std::string_view param);

 private:
  static uint64_t steady_now_ms();
  void recompute_active_locked(uint64_t now_ms);

  mutable std::mutex mu_;
  std::unordered_map<std::string, DynamicFaultDesc> descs_;
  std::unordered_map<std::string, DynamicFaultRule> rules_;
  std::atomic<uint64_t> active_rules_{0};
  std::atomic<uint64_t> rng_state_{0x9e3779b97f4a7c15ULL};
};

struct StaticDynamicFaultRegistrar {
  StaticDynamicFaultRegistrar(const char *name, const char *module,
                              const char *desc, bool may_io_jitter) {
    DynamicFaultRegistry::global().register_descriptor(
        DynamicFaultDesc{name, module, desc, may_io_jitter});
  }
};

// RAII rule guard ensuring deterministic cleanup even on test assertion failures.
class ScopedFaultRule {
 public:
  ScopedFaultRule(std::string name, DynamicFaultRule rule)
      : name_(std::move(name)) {
    (void)DynamicFaultRegistry::global().apply_rule(name_, rule, false);
  }
  ~ScopedFaultRule() {
    if (!name_.empty()) {
      (void)DynamicFaultRegistry::global().disable(name_);
    }
  }
  ScopedFaultRule(const ScopedFaultRule &) = delete;
  ScopedFaultRule &operator=(const ScopedFaultRule &) = delete;

 private:
  std::string name_;
};

#define OSSFS2_DEFINE_FAULT(var_name, module, desc, may_jitter)       \
  static ::OssFileSystem::StaticDynamicFaultRegistrar                 \
      g_ossfs2_dyn_fault_##var_name(#var_name, module, desc, may_jitter)

#define OSSFS2_FAULT_HIT(var_name)                                           \
  (__builtin_expect(                                                         \
       ::OssFileSystem::DynamicFaultRegistry::global().has_active_rules(),   \
       0) &&                                                                 \
   ::OssFileSystem::DynamicFaultRegistry::global().should_trigger(#var_name))

}  // namespace OssFileSystem

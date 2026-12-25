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

// P2-3: Private Pimpl bundle isolating heavyweight OssFs subsystem headers
// from public `fs.h` so modifying any persistence/guard/cache/lock header
// recompiles only ~8 fs/*.cpp TUs instead of 80-92 TUs across the codebase.

#include <vector>

#include "async_continuation_path_lock.h"
#include "common/async_path_lock.h"
#include "common/oplog_persist_engine.h"
#include "common/ops_self_heal.h"
#include "common/persist_slot_table.h"
#include "common/persisted_dir_cursor.h"
#include "fs.h"
#include "hidden_namespace.h"
#include "mmap_node_table.h"
#include "negative_cache.h"
#include "node_table_budget.h"
#include "oss/clouddrive/cd_hardlink.h"
#include "oss/clouddrive/cd_meta_writeback.h"
#include "premount_guard.h"
#include "staged_inode_cache.h"
#include "xattr_cache.h"

namespace OssFileSystem {

struct OssFs::Subsystems {
  explicit Subsystems(uint64_t xattr_ttl_ms)
      : xattr_cache_(XAttrCache::kDefaultMaxNodes, xattr_ttl_ms) {}

  XAttrCache xattr_cache_;
  MountHiddenNamespace hidden_ns_;
  OverwriteRetentionTable overwrite_retention_;
  UnlinkIntentJournal unlink_intent_journal_;
  HiddenDeleteQueue hidden_delete_queue_;
  clouddrive::SymlinkSplitEpochFence symlink_split_epochs_;
  RenameCopyEtagHandoff rename_copy_etag_handoff_;
  NodeTableBudget::Account node_budget_account_{
      &NodeTableBudget::global(),
      static_cast<uint64_t>(reinterpret_cast<uintptr_t>(this))};
  NodeAdmissionQueue node_admission_queue_{&NodeTableBudget::global()};
  AsyncPathLockTable async_path_locks_;
  NodeTableReclaimer node_reclaimer_{&NodeTableBudget::global()};
  ParentDirMetaCoalescer parent_meta_coalescer_;
  clouddrive::DirectoryNlinkTracker dir_nlink_tracker_;
  std::vector<PersistedDirCursorRecord> recovered_dir_cursors_;
  PreMountGuardFs premount_guard_;
  AsyncContinuationPathLock async_path_lock_;
};

}  // namespace OssFileSystem

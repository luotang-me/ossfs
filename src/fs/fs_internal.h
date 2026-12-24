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

#include "fs.h"
#include "fs_subsystems.h"

#define GET_INODE_REF_ONLY_WITH_RET(id)                            \
  auto ref = get_inode_ref((id), InodeRefPathType::kPathTypeNone); \
  DEFER(return_inode_ref(ref));                                    \
  if (!ref.inode) return -ESTALE;

#define GET_INODE_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(id)         \
  auto ref = get_inode_ref((id), InodeRefPathType::kPathTypeRead); \
  DEFER(return_inode_ref(ref));                                    \
  if (!ref.inode) return -ESTALE;

#define GET_PARENT_REF_AND_LOCK_PATH_IF_NEEDED_WITH_RET(pid, name) \
  auto ref = get_inode_ref((pid), (name));                         \
  DEFER(return_inode_ref(ref));                                    \
  if (!ref.parent) return -ESTALE;

#define GET_PARENT_REF2_AND_LOCK_PATH_IF_NEEDED_WITH_RET(pid1, name1, pid2, \
                                                         name2)             \
  auto ref = get_inode_ref((pid1), (name1), (pid2), (name2));               \
  DEFER(return_inode_ref(ref));                                             \
  if (ref.err != 0) return ref.err;                                         \
  if (!ref.ref1.parent || !ref.ref2.parent || !ref.ref1.inode) return -ESTALE;

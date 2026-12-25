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

#include <stdint.h>
#include <sys/ioctl.h>

#ifdef __cplusplus
extern "C" {
#endif

/* P69 (G63-P1-25 / ByteFuse FSX_IOC_GET_DIR_STATE):
 * Read-only diagnostic ioctl returning bounded directory cache/state metadata
 * for both native /dev/fuse and VDUSE/vhost-user mounts. */
struct fsx_dir_state_info {
  uint32_t version;        /* ABI version (= 1) */
  uint32_t flags;          /* bit0: is_dir, bit1: stale, bit2: name_cache_valid */
  uint64_t nodeid;
  uint64_t lookup_cnt;
  uint64_t open_ref_cnt;
  uint64_t cached_entries;
  uint64_t generation;
  uint64_t reserved[2];
};

#define FSX_DIR_STATE_ABI_VERSION 1U
#define FSX_DIR_STATE_FLAG_IS_DIR (1U << 0)
#define FSX_DIR_STATE_FLAG_STALE (1U << 1)
#define FSX_DIR_STATE_FLAG_CACHE_VALID (1U << 2)

#define FSX_IOC_GET_DIR_STATE _IOR('f', 0x61, struct fsx_dir_state_info)

#ifdef __cplusplus
}
#endif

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

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OSSFS2_SHM_RING_MAGIC 0x3253464Fu /* "OFS2" */
#define OSSFS2_SHM_RING_VERSION 1u
#define OSSFS2_SHM_RING_CAP 64u
#define OSSFS2_SHM_RING_MASK (OSSFS2_SHM_RING_CAP - 1u)
#define OSSFS2_SHM_MAX_PATH 512u

enum Ossfs2ShmOp {
  OSSFS2_SHM_OP_NONE = 0,
  OSSFS2_SHM_OP_READ = 1,
  OSSFS2_SHM_OP_STAT = 2,
  OSSFS2_SHM_OP_PING = 3,
};

struct Ossfs2ShmHandshake {
  uint32_t magic;
  uint32_t version;
  uint64_t total_map_size;
};

struct Ossfs2ShmSqe {
  uint64_t user_data;
  uint64_t offset;
  uint32_t length;
  uint32_t arena_offset;
  uint16_t op;
  uint16_t flags;
  uint32_t path_len;
  char path[OSSFS2_SHM_MAX_PATH];
};

struct Ossfs2ShmCqe {
  uint64_t user_data;
  int64_t result; /* >= 0 bytes read / file size, or -errno */
  uint32_t arena_offset;
  uint32_t reserved;
};

/* Shared-memory lock-free SPSC submission/completion ring header mapped at
 * offset 0 of the memfd region. Data arena begins at `arena_offset` (page
 * aligned). Producer/consumer indices are placed on separate 64B cache lines
 * to prevent false sharing. */
struct Ossfs2ShmRingHeader {
  uint32_t magic;
  uint32_t version;
  uint32_t ring_cap;
  uint32_t arena_offset;
  uint64_t arena_size;
  uint64_t reserved0;

  uint32_t sq_tail __attribute__((aligned(64)));
  uint32_t sq_head __attribute__((aligned(64)));
  uint32_t cq_tail __attribute__((aligned(64)));
  uint32_t cq_head __attribute__((aligned(64)));
  uint32_t server_alive __attribute__((aligned(64)));
  uint64_t total_ops __attribute__((aligned(64)));
  uint64_t total_bytes;

  struct Ossfs2ShmSqe sq[OSSFS2_SHM_RING_CAP] __attribute__((aligned(64)));
  struct Ossfs2ShmCqe cq[OSSFS2_SHM_RING_CAP] __attribute__((aligned(64)));
};

/* Client C API exported by libossfs2_bypass.so (3FS USRBIO-style zero-copy
 * batched read/stat over shared memory without /dev/fuse round-trips). */
struct Ossfs2UsrbioCtx;

struct Ossfs2UsrbioReadReq {
  const char *path;
  uint64_t offset;
  uint32_t length;
  uint32_t arena_offset;
  uint64_t user_data;
  ssize_t result;
};

struct Ossfs2UsrbioCtx *ossfs2_usrbio_connect(const char *sock_path);
void ossfs2_usrbio_close(struct Ossfs2UsrbioCtx *ctx);
void *ossfs2_usrbio_arena(struct Ossfs2UsrbioCtx *ctx, size_t *size_out);
int ossfs2_usrbio_submit_read(struct Ossfs2UsrbioCtx *ctx, const char *path,
                              uint64_t offset, uint32_t length,
                              uint32_t arena_offset, uint64_t user_data);
int ossfs2_usrbio_submit_stat(struct Ossfs2UsrbioCtx *ctx, const char *path,
                              uint64_t user_data);
int ossfs2_usrbio_flush(struct Ossfs2UsrbioCtx *ctx);
int ossfs2_usrbio_wait_cqe(struct Ossfs2UsrbioCtx *ctx,
                           struct Ossfs2ShmCqe *out, int timeout_ms);
int ossfs2_usrbio_read_batch(struct Ossfs2UsrbioCtx *ctx,
                             struct Ossfs2UsrbioReadReq *reqs, int count,
                             int timeout_ms);

#ifdef __cplusplus
}
#endif

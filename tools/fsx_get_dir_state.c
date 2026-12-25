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

/* P70 (G63-P2-11): Standalone CLI for querying FSX_IOC_GET_DIR_STATE on a
 * live ossfs2 / VDUSE mount directory. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "common/fsx_ioctl.h"

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "Usage: %s <directory_path>\n", argv[0]);
    return 2;
  }
  int fd = open(argv[1], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) {
    fprintf(stderr, "open(%s) failed: %s\n", argv[1], strerror(errno));
    return 1;
  }
  struct fsx_dir_state_info info;
  memset(&info, 0, sizeof(info));
  if (ioctl(fd, FSX_IOC_GET_DIR_STATE, &info) != 0) {
    int err = errno;
    close(fd);
    fprintf(stderr, "ioctl(FSX_IOC_GET_DIR_STATE) failed: %s\n", strerror(err));
    return 1;
  }
  close(fd);
  printf("{\"version\":%u,\"flags\":%u,\"nodeid\":%llu,\"lookup_cnt\":%llu,"
         "\"open_ref_cnt\":%llu,\"cached_entries\":%llu,\"generation\":%llu}\n",
         info.version, info.flags, (unsigned long long)info.nodeid,
         (unsigned long long)info.lookup_cnt,
         (unsigned long long)info.open_ref_cnt,
         (unsigned long long)info.cached_entries,
         (unsigned long long)info.generation);
  return 0;
}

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

/*
 * P39-5 (ByteFuse prctl_helper.cc): Pre-exec launcher that disables Linux
 * Transparent Huge Pages (PR_SET_THP_DISABLE) BEFORE execvp() so page 0 of the
 * target ossfs2 daemon's heap, stack, and glibc arenas never inherit 2 MiB THP
 * bloat on dense multi-mount nodes.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

#ifndef PR_SET_THP_DISABLE
#define PR_SET_THP_DISABLE 41
#endif

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "Usage: %s <program> [args...]\n", argv[0]);
    return 2;
  }
  if (prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0) != 0) {
    fprintf(stderr, "ossfs2-prctl-exec: warning: prctl(PR_SET_THP_DISABLE) failed: %s\n",
            strerror(errno));
  }
  execvp(argv[1], &argv[1]);
  fprintf(stderr, "ossfs2-prctl-exec: execvp(%s) failed: %s\n", argv[1],
          strerror(errno));
  return 127;
}

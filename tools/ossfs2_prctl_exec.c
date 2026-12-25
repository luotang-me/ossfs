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
#ifndef PR_SET_IO_FLUSHER
#define PR_SET_IO_FLUSHER 57
#endif

#include <stdlib.h>

int main(int argc, char **argv) {
  int cmd_idx = 1;
  if (argc >= 2 && strcmp(argv[1], "--") == 0) {
    cmd_idx = 2;
  }
  if (argc <= cmd_idx) {
    fprintf(stderr, "Usage: %s [--] <program> [args...]\n", argv[0]);
    return 2;
  }
  /* P70 (G63-P1-27): Support flagfile THP opt-out so hosts can disable
   * PR_SET_THP_DISABLE without rebuilding or editing unit files. */
  const char *opt_out_file = getenv("OSSFS2_THP_OPT_OUT_FILE");
  if (!opt_out_file || opt_out_file[0] == '\0') {
    opt_out_file = "/etc/ossfs2/disable_thp_prctl";
  }
  const char *disable_thp_env = getenv("OSSFS2_KEEP_THP");
  int skip_thp = (disable_thp_env && strcmp(disable_thp_env, "1") == 0) ||
                 (access(opt_out_file, F_OK) == 0);
  if (!skip_thp && prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0) != 0) {
    fprintf(stderr, "ossfs2-prctl-exec: warning: prctl(PR_SET_THP_DISABLE) failed: %s\n",
            strerror(errno));
  }
  const char *no_iof = getenv("OSSFS2_DISABLE_IO_FLUSHER");
  if (!no_iof || strcmp(no_iof, "1") != 0) {
    if (prctl(PR_SET_IO_FLUSHER, 1, 0, 0, 0) != 0 && errno != EPERM &&
        errno != EINVAL) {
      fprintf(stderr,
              "ossfs2-prctl-exec: warning: prctl(PR_SET_IO_FLUSHER) failed: %s\n",
              strerror(errno));
    }
  }
  execvp(argv[cmd_idx], &argv[cmd_idx]);
  int err = errno;
  fprintf(stderr, "ossfs2-prctl-exec: execvp(%s) failed: %s\n", argv[cmd_idx],
          strerror(err));
  /* POSIX shell convention: 127 = ENOENT (command not found), 126 = EACCES/other exec error */
  return (err == ENOENT) ? 127 : 126;
}

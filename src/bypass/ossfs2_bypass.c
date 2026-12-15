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
 * libossfs2_bypass.so — DAOS libioil-style LD_PRELOAD userspace read-bypass
 * library for older Linux kernels (3.10 / 4.19 / 5.4 / 5.15) that lack kernel
 * FUSE_PASSTHROUGH (6.9+) and FUSE_IO_URING (6.14+).
 *
 * How it works:
 *   1. Configure one or more mount prefixes via:
 *        OSSFS2_BYPASS_MOUNT="/mnt/gdrive:/mnt/onedrive"
 *      and launch applications with:
 *        LD_PRELOAD=/usr/local/lib64/ossfs2/libossfs2_bypass.so \
 *        OSSFS2_BYPASS_MOUNT=/mnt/gdrive <app>
 *   2. For pure read-only opens (O_RDONLY, no O_CREAT/O_TRUNC/O_APPEND/
 *      O_DIRECTORY/O_PATH/O_NOFOLLOW/O_TMPFILE) resolving inside a configured
 *      mount prefix, this library issues a single fast local getxattr() query
 *      for the hidden coherent xattr "user.clouddrive.local_cache_path".
 *   3. When ossfs2 confirms the file is clean (not dirty/uploading/journaled)
 *      and 100% populated in its content-addressed SparseReadCache, it returns
 *      the canonical absolute path of the immutable per-instance local .full
 *      hard link.
 *   4. libossfs2_bypass.so opens that local backing file directly and returns
 *      the native kernel fd (or FILE* for fopen/fopen64). All subsequent
 *      read()/pread()/preadv()/lseek()/fstat()/mmap()/sendfile()/splice()/dup()
 *      /close() execute directly in the Linux kernel Page Cache with ZERO FUSE
 *      context switches and POSIX-safe unlink-on-LRU-eviction semantics.
 *   5. Any miss, permission error (0600 cross-UID), or eviction race restores
 *      errno and transparently falls back to the real FUSE open().
 *
 * Environment variables:
 *   OSSFS2_BYPASS_MOUNT      Colon-separated mountpoint prefixes to accelerate.
 *   OSSFS2_BYPASS_CACHE_DIR  Optional allowlisted canonical cache directory
 *                            prefix (rejects xattr paths outside this dir).
 *   OSSFS2_BYPASS_DISABLE    Set to "1" to disable bypass without unsetting
 *                            LD_PRELOAD.
 *   OSSFS2_BYPASS_LOG        Set to "1" to print hit/miss/fallback counters to
 *                            stderr on process exit.
 */

#undef _FORTIFY_SOURCE
#undef _FILE_OFFSET_BITS
#define _GNU_SOURCE
#define _LARGEFILE64_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <poll.h>
#include <unistd.h>

#include "ossfs2_shm_ring.h"

#ifndef FUSE_SUPER_MAGIC
#define FUSE_SUPER_MAGIC 0x65735546
#endif

#define OSSFS2_BYPASS_XATTR "user.clouddrive.local_cache_path"
#define OSSFS2_MAX_MOUNTS 32

typedef int (*real_open_fn)(const char *, int, ...);
typedef int (*real_openat_fn)(int, const char *, int, ...);
typedef int (*real_open_2_fn)(const char *, int);
typedef int (*real_openat_2_fn)(int, const char *, int);
typedef FILE *(*real_fopen_fn)(const char *, const char *);

static pthread_once_t g_init_once = PTHREAD_ONCE_INIT;
static pthread_rwlock_t g_cfg_rwlock = PTHREAD_RWLOCK_INITIALIZER;

static real_open_fn g_real_open = NULL;
static real_open_fn g_real_open64 = NULL;
static real_openat_fn g_real_openat = NULL;
static real_openat_fn g_real_openat64 = NULL;
static real_open_2_fn g_real_open_2 = NULL;
static real_open_2_fn g_real_open64_2 = NULL;
static real_openat_2_fn g_real_openat_2 = NULL;
static real_openat_2_fn g_real_openat64_2 = NULL;
static real_fopen_fn g_real_fopen = NULL;
static real_fopen_fn g_real_fopen64 = NULL;

static char g_mounts[OSSFS2_MAX_MOUNTS][PATH_MAX];
static size_t g_mount_lens[OSSFS2_MAX_MOUNTS];
static size_t g_mount_count = 0;
static char g_cache_dir[PATH_MAX];
static size_t g_cache_dir_len = 0;
static bool g_disabled = false;
static _Atomic bool g_log_enabled = false;

static _Atomic uint64_t g_hits = 0;
static _Atomic uint64_t g_misses = 0;
static _Atomic uint64_t g_fallbacks = 0;

static __thread int tl_in_bypass = 0;

/* Normalize a slash-rooted path (resolving ".", "..", and duplicate "/") into
 * out[out_sz] without touching the filesystem. Returns false on overflow or if
 * input does not start with '/'. */
static bool normalize_abs_path(const char *in, char *out, size_t out_sz) {
  if (!in || in[0] != '/' || out_sz < 2) return false;

  size_t out_len = 0;
  out[out_len++] = '/';

  const char *p = in;
  while (*p != '\0') {
    while (*p == '/') p++;
    if (*p == '\0') break;
    const char *seg = p;
    while (*p != '\0' && *p != '/') p++;
    size_t slen = (size_t)(p - seg);

    if (slen == 1 && seg[0] == '.') {
      continue;
    }
    if (slen == 2 && seg[0] == '.' && seg[1] == '.') {
      if (out_len > 1) {
        while (out_len > 1 && out[out_len - 1] != '/') out_len--;
        if (out_len > 1) out_len--;
      }
      continue;
    }
    if (out_len > 1) {
      if (out_len + 1 >= out_sz) return false;
      out[out_len++] = '/';
    }
    if (out_len + slen >= out_sz) return false;
    memcpy(out + out_len, seg, slen);
    out_len += slen;
  }
  out[out_len] = '\0';
  return true;
}

static void parse_config_locked(void) {
  g_mount_count = 0;
  g_cache_dir[0] = '\0';
  g_cache_dir_len = 0;
  g_disabled = false;
  atomic_store_explicit(&g_log_enabled, false, memory_order_relaxed);

  const char *dis = getenv("OSSFS2_BYPASS_DISABLE");
  if (dis && dis[0] == '1' && dis[1] == '\0') {
    g_disabled = true;
    return;
  }
  const char *log_env = getenv("OSSFS2_BYPASS_LOG");
  if (log_env && log_env[0] == '1' && log_env[1] == '\0') {
    atomic_store_explicit(&g_log_enabled, true, memory_order_relaxed);
  }

  const char *cdir = getenv("OSSFS2_BYPASS_CACHE_DIR");
  if (cdir && cdir[0] == '/') {
    char norm[PATH_MAX];
    if (normalize_abs_path(cdir, norm, sizeof(norm))) {
      size_t nlen = strlen(norm);
      if (nlen >= 2) {
        memcpy(g_cache_dir, norm, nlen + 1);
        g_cache_dir_len = nlen;
      }
    }
  }

  const char *mounts = getenv("OSSFS2_BYPASS_MOUNT");
  if (!mounts || mounts[0] == '\0') return;

  const char *p = mounts;
  while (*p != '\0' && g_mount_count < OSSFS2_MAX_MOUNTS) {
    const char *colon = strchr(p, ':');
    size_t len = colon ? (size_t)(colon - p) : strlen(p);
    if (len >= 2 && len < PATH_MAX && p[0] == '/') {
      char raw[PATH_MAX];
      memcpy(raw, p, len);
      raw[len] = '\0';
      char norm[PATH_MAX];
      if (normalize_abs_path(raw, norm, sizeof(norm))) {
        size_t nlen = strlen(norm);
        /* Never match "/" root mountpoint to avoid probing every host file. */
        if (nlen >= 2) {
          memcpy(g_mounts[g_mount_count], norm, nlen + 1);
          g_mount_lens[g_mount_count] = nlen;
          g_mount_count++;
        }
      }
    }
    if (!colon) break;
    p = colon + 1;
  }
}

static void init_symbols_once(void) {
  g_real_open = (real_open_fn)dlsym(RTLD_NEXT, "open");
  g_real_open64 = (real_open_fn)dlsym(RTLD_NEXT, "open64");
  if (!g_real_open64) g_real_open64 = g_real_open;
  g_real_openat = (real_openat_fn)dlsym(RTLD_NEXT, "openat");
  g_real_openat64 = (real_openat_fn)dlsym(RTLD_NEXT, "openat64");
  if (!g_real_openat64) g_real_openat64 = g_real_openat;
  g_real_open_2 = (real_open_2_fn)dlsym(RTLD_NEXT, "__open_2");
  g_real_open64_2 = (real_open_2_fn)dlsym(RTLD_NEXT, "__open64_2");
  if (!g_real_open64_2) g_real_open64_2 = g_real_open_2;
  g_real_openat_2 = (real_openat_2_fn)dlsym(RTLD_NEXT, "__openat_2");
  g_real_openat64_2 = (real_openat_2_fn)dlsym(RTLD_NEXT, "__openat64_2");
  if (!g_real_openat64_2) g_real_openat64_2 = g_real_openat_2;
  g_real_fopen = (real_fopen_fn)dlsym(RTLD_NEXT, "fopen");
  g_real_fopen64 = (real_fopen_fn)dlsym(RTLD_NEXT, "fopen64");
  if (!g_real_fopen64) g_real_fopen64 = g_real_fopen;

  pthread_rwlock_wrlock(&g_cfg_rwlock);
  parse_config_locked();
  pthread_rwlock_unlock(&g_cfg_rwlock);
}

static inline void ensure_init(void) {
  pthread_once(&g_init_once, init_symbols_once);
}

static bool is_flags_bypass_eligible(int flags) {
  if ((flags & O_ACCMODE) != O_RDONLY) return false;
  int forbidden = O_CREAT | O_TRUNC | O_APPEND | O_EXCL | O_DIRECTORY |
                  O_NOFOLLOW;
#ifdef O_PATH
  forbidden |= O_PATH;
#endif
#ifdef O_TMPFILE
  forbidden |= O_TMPFILE;
#endif
  return (flags & forbidden) == 0;
}

static bool is_fopen_mode_readonly(const char *mode) {
  if (!mode || mode[0] != 'r') return false;
  for (const char *p = mode + 1; *p != '\0'; p++) {
    if (*p == '+' || *p == 'w' || *p == 'a' || *p == 'x') return false;
  }
  return true;
}

static bool matches_mount_prefix_locked(const char *abs_path) {
  if (!abs_path || abs_path[0] != '/') return false;
  for (size_t i = 0; i < g_mount_count; i++) {
    size_t mlen = g_mount_lens[i];
    if (strncmp(abs_path, g_mounts[i], mlen) == 0 && abs_path[mlen] == '/') {
      return true;
    }
  }
  return false;
}

static bool match_mount_and_snapshot_cfg(const char *abs_path,
                                         char *cache_dir_out,
                                         size_t *cache_dir_len_out) {
  pthread_rwlock_rdlock(&g_cfg_rwlock);
  bool ok = !g_disabled && g_mount_count > 0 &&
            matches_mount_prefix_locked(abs_path);
  if (ok) {
    size_t clen = g_cache_dir_len;
    if (clen >= PATH_MAX) clen = 0;
    if (clen > 0) memcpy(cache_dir_out, g_cache_dir, clen + 1);
    else cache_dir_out[0] = '\0';
    *cache_dir_len_out = clen;
  }
  pthread_rwlock_unlock(&g_cfg_rwlock);
  return ok;
}

static bool resolve_path_for_bypass(int dirfd, const char *pathname,
                                    char *out, size_t out_sz) {
  if (!pathname || pathname[0] == '\0') return false;
  if (pathname[0] == '/') {
    return normalize_abs_path(pathname, out, out_sz);
  }

  char base[PATH_MAX];
  if (dirfd == AT_FDCWD) {
    if (!getcwd(base, sizeof(base))) return false;
  } else {
    char proc_fd[64];
    int n = snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", dirfd);
    if (n <= 0 || (size_t)n >= sizeof(proc_fd)) return false;
    ssize_t rl = readlink(proc_fd, base, sizeof(base) - 1);
    if (rl <= 0 || (size_t)rl >= sizeof(base)) return false;
    base[rl] = '\0';
    if (base[0] != '/') return false;
  }

  size_t blen = strlen(base);
  size_t plen = strlen(pathname);
  if (blen + 1 + plen >= PATH_MAX) return false;
  char combined[PATH_MAX];
  memcpy(combined, base, blen);
  combined[blen] = '/';
  memcpy(combined + blen + 1, pathname, plen + 1);
  return normalize_abs_path(combined, out, out_sz);
}

static bool is_safe_cache_path(const char *path, const char *cache_dir,
                               size_t cache_dir_len) {
  if (!path || path[0] != '/') return false;
  size_t len = strlen(path);
  /* Require immutable per-instance hard link published by SparseReadCache. */
  const char *suffix = ".full";
  size_t slen = 5;
  if (len <= slen + 1 || strcmp(path + len - slen, suffix) != 0) {
    return false;
  }
  /* Reject any unnormalized parent traversal segments. */
  if (strstr(path, "/../") != NULL) return false;
  if (len >= 3 && strcmp(path + len - 3, "/..") == 0) return false;
  if (cache_dir_len > 0) {
    if (len <= cache_dir_len + 1 ||
        strncmp(path, cache_dir, cache_dir_len) != 0 ||
        path[cache_dir_len] != '/') {
      return false;
    }
  }
  return true;
}

/* Attempts to resolve the immutable local .full cache path for
 * (dirfd, pathname), verifying that resolved lives on a real FUSE mount and
 * recording its expected file size for post-open validation. */
static bool probe_local_cache_path(int dirfd, const char *pathname,
                                   char *cache_path_out, size_t out_sz,
                                   off_t *expected_size_out) {
  /* Fast check under shared rwlock before touching path resolution. */
  pthread_rwlock_rdlock(&g_cfg_rwlock);
  bool active = !g_disabled && g_mount_count > 0;
  pthread_rwlock_unlock(&g_cfg_rwlock);
  if (!active) return false;

  char resolved[PATH_MAX];
  if (!resolve_path_for_bypass(dirfd, pathname, resolved, sizeof(resolved))) {
    return false;
  }
  char cache_dir_snap[PATH_MAX];
  size_t cache_dir_len_snap = 0;
  if (!match_mount_and_snapshot_cfg(resolved, cache_dir_snap,
                                    &cache_dir_len_snap)) {
    return false;
  }

  /* Prevent confused-deputy xattr spoofing if the mountpoint is unmounted or
   * replaced by a non-FUSE directory where an attacker can set user.* xattrs. */
  struct statfs sfs;
  if (statfs(resolved, &sfs) != 0 ||
      (unsigned long)sfs.f_type != (unsigned long)FUSE_SUPER_MAGIC) {
    atomic_fetch_add_explicit(&g_misses, 1, memory_order_relaxed);
    return false;
  }
  struct stat rst;
  if (stat(resolved, &rst) != 0 || !S_ISREG(rst.st_mode) || rst.st_size <= 0) {
    atomic_fetch_add_explicit(&g_misses, 1, memory_order_relaxed);
    return false;
  }

  ssize_t xlen =
      getxattr(resolved, OSSFS2_BYPASS_XATTR, cache_path_out, out_sz - 1);
  if (xlen <= 0 || (size_t)xlen >= out_sz) {
    atomic_fetch_add_explicit(&g_misses, 1, memory_order_relaxed);
    return false;
  }
  cache_path_out[xlen] = '\0';
  if (!is_safe_cache_path(cache_path_out, cache_dir_snap, cache_dir_len_snap)) {
    atomic_fetch_add_explicit(&g_misses, 1, memory_order_relaxed);
    return false;
  }
  if (expected_size_out) *expected_size_out = rst.st_size;
  return true;
}

static int try_bypass_open(int dirfd, const char *pathname, int flags,
                           real_open_fn open_impl) {
  if (!is_flags_bypass_eligible(flags) || !open_impl) return -2;

  int saved_errno = errno;
  tl_in_bypass = 1;
  char cache_path[PATH_MAX];
  off_t expected_size = 0;
  int fd = -2;
  if (probe_local_cache_path(dirfd, pathname, cache_path, sizeof(cache_path),
                             &expected_size)) {
    fd = open_impl(cache_path, flags | O_NOFOLLOW);
    if (fd >= 0) {
      struct stat cst;
      if (fstat(fd, &cst) == 0 && S_ISREG(cst.st_mode) &&
          cst.st_uid == geteuid() && cst.st_size == expected_size) {
        atomic_fetch_add_explicit(&g_hits, 1, memory_order_relaxed);
        tl_in_bypass = 0;
        errno = saved_errno;
        return fd;
      }
      close(fd);
    }
    atomic_fetch_add_explicit(&g_fallbacks, 1, memory_order_relaxed);
    fd = -2;
  }
  tl_in_bypass = 0;
  errno = saved_errno;
  return fd;
}

static inline bool open_needs_mode(int flags) {
  if (flags & O_CREAT) return true;
#ifdef O_TMPFILE
  if ((flags & O_TMPFILE) == O_TMPFILE) return true;
#endif
  return false;
}

__attribute__((visibility("default")))
int open(const char *pathname, int flags, ...) {
  ensure_init();
  mode_t mode = 0;
  bool has_mode = open_needs_mode(flags);
  if (has_mode) {
    va_list ap;
    va_start(ap, flags);
    mode = (mode_t)va_arg(ap, unsigned int);
    va_end(ap);
  }
  if (!tl_in_bypass && !has_mode) {
    int fd = try_bypass_open(AT_FDCWD, pathname, flags, g_real_open);
    if (fd >= 0) return fd;
  }
  return has_mode ? g_real_open(pathname, flags, mode)
                  : g_real_open(pathname, flags);
}

__attribute__((visibility("default")))
int open64(const char *pathname, int flags, ...) {
  ensure_init();
  mode_t mode = 0;
  bool has_mode = open_needs_mode(flags);
  if (has_mode) {
    va_list ap;
    va_start(ap, flags);
    mode = (mode_t)va_arg(ap, unsigned int);
    va_end(ap);
  }
  if (!tl_in_bypass && !has_mode) {
    int fd = try_bypass_open(AT_FDCWD, pathname, flags, g_real_open64);
    if (fd >= 0) return fd;
  }
  return has_mode ? g_real_open64(pathname, flags, mode)
                  : g_real_open64(pathname, flags);
}

__attribute__((visibility("default")))
int openat(int dirfd, const char *pathname, int flags, ...) {
  ensure_init();
  mode_t mode = 0;
  bool has_mode = open_needs_mode(flags);
  if (has_mode) {
    va_list ap;
    va_start(ap, flags);
    mode = (mode_t)va_arg(ap, unsigned int);
    va_end(ap);
  }
  if (!tl_in_bypass && !has_mode) {
    int fd = try_bypass_open(dirfd, pathname, flags, g_real_open);
    if (fd >= 0) return fd;
  }
  return has_mode ? g_real_openat(dirfd, pathname, flags, mode)
                  : g_real_openat(dirfd, pathname, flags);
}

__attribute__((visibility("default")))
int openat64(int dirfd, const char *pathname, int flags, ...) {
  ensure_init();
  mode_t mode = 0;
  bool has_mode = open_needs_mode(flags);
  if (has_mode) {
    va_list ap;
    va_start(ap, flags);
    mode = (mode_t)va_arg(ap, unsigned int);
    va_end(ap);
  }
  if (!tl_in_bypass && !has_mode) {
    int fd = try_bypass_open(dirfd, pathname, flags, g_real_open64);
    if (fd >= 0) return fd;
  }
  return has_mode ? g_real_openat64(dirfd, pathname, flags, mode)
                  : g_real_openat64(dirfd, pathname, flags);
}

__attribute__((visibility("default")))
int __open_2(const char *pathname, int flags) {
  ensure_init();
  if (!tl_in_bypass) {
    int fd = try_bypass_open(AT_FDCWD, pathname, flags, g_real_open);
    if (fd >= 0) return fd;
  }
  return g_real_open_2 ? g_real_open_2(pathname, flags)
                       : g_real_open(pathname, flags);
}

__attribute__((visibility("default")))
int __open64_2(const char *pathname, int flags) {
  ensure_init();
  if (!tl_in_bypass) {
    int fd = try_bypass_open(AT_FDCWD, pathname, flags, g_real_open64);
    if (fd >= 0) return fd;
  }
  return g_real_open64_2 ? g_real_open64_2(pathname, flags)
                         : g_real_open64(pathname, flags);
}

__attribute__((visibility("default")))
int __openat_2(int dirfd, const char *pathname, int flags) {
  ensure_init();
  if (!tl_in_bypass) {
    int fd = try_bypass_open(dirfd, pathname, flags, g_real_open);
    if (fd >= 0) return fd;
  }
  return g_real_openat_2 ? g_real_openat_2(dirfd, pathname, flags)
                         : g_real_openat(dirfd, pathname, flags);
}

__attribute__((visibility("default")))
int __openat64_2(int dirfd, const char *pathname, int flags) {
  ensure_init();
  if (!tl_in_bypass) {
    int fd = try_bypass_open(dirfd, pathname, flags, g_real_open64);
    if (fd >= 0) return fd;
  }
  return g_real_openat64_2 ? g_real_openat64_2(dirfd, pathname, flags)
                           : g_real_openat64(dirfd, pathname, flags);
}

static FILE *try_bypass_fopen(const char *pathname, const char *mode,
                              real_open_fn open_impl) {
  int flags = O_RDONLY;
  if (mode && strchr(mode, 'e') != NULL) {
    flags |= O_CLOEXEC;
  }
  int fd = try_bypass_open(AT_FDCWD, pathname, flags, open_impl);
  if (fd < 0) return NULL;
  int saved_errno = errno;
  FILE *fp = fdopen(fd, mode);
  if (!fp) {
    close(fd);
    atomic_fetch_add_explicit(&g_fallbacks, 1, memory_order_relaxed);
    errno = saved_errno;
    return NULL;
  }
  errno = saved_errno;
  return fp;
}

__attribute__((visibility("default")))
FILE *fopen(const char *pathname, const char *mode) {
  ensure_init();
  if (!tl_in_bypass && is_fopen_mode_readonly(mode) && g_real_open) {
    FILE *fp = try_bypass_fopen(pathname, mode, g_real_open);
    if (fp) return fp;
  }
  return g_real_fopen(pathname, mode);
}

__attribute__((visibility("default")))
FILE *fopen64(const char *pathname, const char *mode) {
  ensure_init();
  if (!tl_in_bypass && is_fopen_mode_readonly(mode) && g_real_open64) {
    FILE *fp = try_bypass_fopen(pathname, mode, g_real_open64);
    if (fp) return fp;
  }
  return g_real_fopen64(pathname, mode);
}

__attribute__((visibility("default")))
void ossfs2_bypass_get_stats(uint64_t *hits, uint64_t *misses,
                             uint64_t *fallbacks) {
  if (hits) *hits = atomic_load_explicit(&g_hits, memory_order_relaxed);
  if (misses) *misses = atomic_load_explicit(&g_misses, memory_order_relaxed);
  if (fallbacks) {
    *fallbacks = atomic_load_explicit(&g_fallbacks, memory_order_relaxed);
  }
}

__attribute__((visibility("default")))
void ossfs2_bypass_reload_config(void) {
  ensure_init();
  pthread_rwlock_wrlock(&g_cfg_rwlock);
  parse_config_locked();
  pthread_rwlock_unlock(&g_cfg_rwlock);
}

__attribute__((destructor))
static void ossfs2_bypass_fini(void) {
  if (!atomic_load_explicit(&g_log_enabled, memory_order_relaxed)) return;
  uint64_t h = atomic_load_explicit(&g_hits, memory_order_relaxed);
  uint64_t m = atomic_load_explicit(&g_misses, memory_order_relaxed);
  uint64_t f = atomic_load_explicit(&g_fallbacks, memory_order_relaxed);
  if (h + m + f > 0) {
    char buf[128];
    int len = snprintf(buf, sizeof(buf),
                       "[ossfs2_bypass] hits=%llu misses=%llu fallbacks=%llu\n",
                       (unsigned long long)h, (unsigned long long)m,
                       (unsigned long long)f);
    if (len > 0) {
      ssize_t wn = write(STDERR_FILENO, buf, (size_t)len);
      (void)wn;
    }
  }
}

/* ==================== P1-4: 3FS USRBIO-style SHM Ring Client API ==================== */

struct Ossfs2UsrbioCtx {
  int sock_fd;
  int shm_fd;
  int sq_efd;
  int cq_efd;
  void *map_ptr;
  size_t map_size;
  struct Ossfs2ShmRingHeader *hdr;
  uint8_t *arena;
  size_t arena_size;
};

__attribute__((visibility("default")))
struct Ossfs2UsrbioCtx *ossfs2_usrbio_connect(const char *sock_path) {
  if (!sock_path || sock_path[0] == '\0') {
    errno = EINVAL;
    return NULL;
  }
  size_t slen = strlen(sock_path);
  struct sockaddr_un addr;
  if (slen >= sizeof(addr.sun_path)) {
    errno = ENAMETOOLONG;
    return NULL;
  }

  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return NULL;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  memcpy(addr.sun_path, sock_path, slen);
  if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    int e = errno;
    close(fd);
    errno = e;
    return NULL;
  }

  struct Ossfs2ShmHandshake hs;
  memset(&hs, 0, sizeof(hs));
  struct iovec iov;
  iov.iov_base = &hs;
  iov.iov_len = sizeof(hs);
  union {
    char buf[CMSG_SPACE(sizeof(int) * 3)];
    struct cmsghdr align;
  } u;
  memset(&u, 0, sizeof(u));
  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = u.buf;
  msg.msg_controllen = sizeof(u.buf);

  ssize_t n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
  if (n != (ssize_t)sizeof(hs) || hs.magic != OSSFS2_SHM_RING_MAGIC ||
      hs.version != OSSFS2_SHM_RING_VERSION ||
      hs.total_map_size < sizeof(struct Ossfs2ShmRingHeader)) {
    close(fd);
    errno = EPROTO;
    return NULL;
  }

  int fds[3] = {-1, -1, -1};
  struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
  if (cmsg && cmsg->cmsg_level == SOL_SOCKET &&
      cmsg->cmsg_type == SCM_RIGHTS &&
      cmsg->cmsg_len >= CMSG_LEN(sizeof(fds))) {
    memcpy(fds, CMSG_DATA(cmsg), sizeof(fds));
  }
  if (fds[0] < 0 || fds[1] < 0 || fds[2] < 0) {
    if (fds[0] >= 0) close(fds[0]);
    if (fds[1] >= 0) close(fds[1]);
    if (fds[2] >= 0) close(fds[2]);
    close(fd);
    errno = EPROTO;
    return NULL;
  }

  void *map_ptr = mmap(NULL, (size_t)hs.total_map_size, PROT_READ | PROT_WRITE,
                       MAP_SHARED, fds[0], 0);
  if (map_ptr == MAP_FAILED) {
    int e = errno;
    close(fds[0]);
    close(fds[1]);
    close(fds[2]);
    close(fd);
    errno = e;
    return NULL;
  }

  struct Ossfs2ShmRingHeader *hdr = (struct Ossfs2ShmRingHeader *)map_ptr;
  if (hdr->magic != OSSFS2_SHM_RING_MAGIC ||
      hdr->ring_cap != OSSFS2_SHM_RING_CAP ||
      (uint64_t)hdr->arena_offset + hdr->arena_size > hs.total_map_size) {
    munmap(map_ptr, (size_t)hs.total_map_size);
    close(fds[0]);
    close(fds[1]);
    close(fds[2]);
    close(fd);
    errno = EPROTO;
    return NULL;
  }

  struct Ossfs2UsrbioCtx *ctx =
      (struct Ossfs2UsrbioCtx *)calloc(1, sizeof(struct Ossfs2UsrbioCtx));
  if (!ctx) {
    munmap(map_ptr, (size_t)hs.total_map_size);
    close(fds[0]);
    close(fds[1]);
    close(fds[2]);
    close(fd);
    errno = ENOMEM;
    return NULL;
  }
  ctx->sock_fd = fd;
  ctx->shm_fd = fds[0];
  ctx->sq_efd = fds[1];
  ctx->cq_efd = fds[2];
  ctx->map_ptr = map_ptr;
  ctx->map_size = (size_t)hs.total_map_size;
  ctx->hdr = hdr;
  ctx->arena = (uint8_t *)map_ptr + hdr->arena_offset;
  ctx->arena_size = (size_t)hdr->arena_size;
  return ctx;
}

__attribute__((visibility("default")))
void ossfs2_usrbio_close(struct Ossfs2UsrbioCtx *ctx) {
  if (!ctx) return;
  if (ctx->map_ptr && ctx->map_ptr != MAP_FAILED) {
    munmap(ctx->map_ptr, ctx->map_size);
  }
  if (ctx->sock_fd >= 0) close(ctx->sock_fd);
  if (ctx->shm_fd >= 0) close(ctx->shm_fd);
  if (ctx->sq_efd >= 0) close(ctx->sq_efd);
  if (ctx->cq_efd >= 0) close(ctx->cq_efd);
  free(ctx);
}

__attribute__((visibility("default")))
void *ossfs2_usrbio_arena(struct Ossfs2UsrbioCtx *ctx, size_t *size_out) {
  if (!ctx) return NULL;
  if (size_out) *size_out = ctx->arena_size;
  return ctx->arena;
}

static int usrbio_submit_common(struct Ossfs2UsrbioCtx *ctx, uint16_t op,
                                const char *path, uint64_t offset,
                                uint32_t length, uint32_t arena_offset,
                                uint64_t user_data) {
  if (!ctx || !ctx->hdr || !path) return -EINVAL;
  if (!__atomic_load_n(&ctx->hdr->server_alive, __ATOMIC_ACQUIRE)) {
    return -EPIPE;
  }
  size_t plen = strlen(path);
  if (plen == 0 || plen >= OSSFS2_SHM_MAX_PATH) return -ENAMETOOLONG;
  if (op == OSSFS2_SHM_OP_READ &&
      (uint64_t)arena_offset + (uint64_t)length > ctx->arena_size) {
    return -EINVAL;
  }
  uint32_t tail = __atomic_load_n(&ctx->hdr->sq_tail, __ATOMIC_RELAXED);
  uint32_t head = __atomic_load_n(&ctx->hdr->sq_head, __ATOMIC_ACQUIRE);
  if ((tail - head) >= OSSFS2_SHM_RING_CAP) return -EAGAIN;

  struct Ossfs2ShmSqe *sqe = &ctx->hdr->sq[tail & OSSFS2_SHM_RING_MASK];
  sqe->user_data = user_data;
  sqe->offset = offset;
  sqe->length = length;
  sqe->arena_offset = arena_offset;
  sqe->op = op;
  sqe->flags = 0;
  sqe->path_len = (uint32_t)plen;
  memcpy(sqe->path, path, plen + 1);

  __atomic_store_n(&ctx->hdr->sq_tail, tail + 1, __ATOMIC_RELEASE);
  return 0;
}

__attribute__((visibility("default")))
int ossfs2_usrbio_submit_read(struct Ossfs2UsrbioCtx *ctx, const char *path,
                              uint64_t offset, uint32_t length,
                              uint32_t arena_offset, uint64_t user_data) {
  return usrbio_submit_common(ctx, OSSFS2_SHM_OP_READ, path, offset, length,
                              arena_offset, user_data);
}

__attribute__((visibility("default")))
int ossfs2_usrbio_submit_stat(struct Ossfs2UsrbioCtx *ctx, const char *path,
                              uint64_t user_data) {
  return usrbio_submit_common(ctx, OSSFS2_SHM_OP_STAT, path, 0, 0, 0,
                              user_data);
}

__attribute__((visibility("default")))
int ossfs2_usrbio_flush(struct Ossfs2UsrbioCtx *ctx) {
  if (!ctx || ctx->sq_efd < 0) return -EINVAL;
  uint64_t one = 1;
  ssize_t w = write(ctx->sq_efd, &one, sizeof(one));
  if (w < 0 && errno != EAGAIN) return -errno;
  return 0;
}

__attribute__((visibility("default")))
int ossfs2_usrbio_wait_cqe(struct Ossfs2UsrbioCtx *ctx,
                           struct Ossfs2ShmCqe *out, int timeout_ms) {
  if (!ctx || !ctx->hdr || !out) return -EINVAL;
  while (1) {
    uint32_t head = __atomic_load_n(&ctx->hdr->cq_head, __ATOMIC_RELAXED);
    uint32_t tail = __atomic_load_n(&ctx->hdr->cq_tail, __ATOMIC_ACQUIRE);
    if (head != tail) {
      *out = ctx->hdr->cq[head & OSSFS2_SHM_RING_MASK];
      __atomic_store_n(&ctx->hdr->cq_head, head + 1, __ATOMIC_RELEASE);
      return 0;
    }
    if (!__atomic_load_n(&ctx->hdr->server_alive, __ATOMIC_ACQUIRE)) {
      return -EPIPE;
    }
    struct pollfd pfd;
    pfd.fd = ctx->cq_efd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr == 0) return -ETIMEDOUT;
    if (pr < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    uint64_t val = 0;
    ssize_t rn = read(ctx->cq_efd, &val, sizeof(val));
    (void)rn;
  }
}

__attribute__((visibility("default")))
int ossfs2_usrbio_read_batch(struct Ossfs2UsrbioCtx *ctx,
                             struct Ossfs2UsrbioReadReq *reqs, int count,
                             int timeout_ms) {
  if (!ctx || !reqs || count <= 0 || count > (int)OSSFS2_SHM_RING_CAP) {
    return -EINVAL;
  }
  for (int i = 0; i < count; ++i) {
    reqs[i].result = -EIO;
    int sr = ossfs2_usrbio_submit_read(ctx, reqs[i].path, reqs[i].offset,
                                       reqs[i].length, reqs[i].arena_offset,
                                       (uint64_t)i);
    if (sr < 0) return sr;
  }
  int fr = ossfs2_usrbio_flush(ctx);
  if (fr < 0) return fr;
  int got = 0;
  while (got < count) {
    struct Ossfs2ShmCqe cqe;
    int wr = ossfs2_usrbio_wait_cqe(ctx, &cqe, timeout_ms);
    if (wr < 0) return wr;
    if (cqe.user_data < (uint64_t)count) {
      reqs[cqe.user_data].result = (ssize_t)cqe.result;
    }
    got++;
  }
  return got;
}

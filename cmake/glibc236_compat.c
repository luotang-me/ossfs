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
 * Compatibility wrappers for glibc 2.38+ C23 __isoc23_* symbols so binaries
 * compiled on newer toolchains (e.g. Debian 13 / glibc 2.41) can run cleanly
 * on glibc 2.36 hosts (e.g. Debian 12) when OSSFS_GLIBC_COMPAT_236=ON.
 */

#include <stdarg.h>
#include <stdint.h>

extern int __isoc99_vsscanf(const char *str, const char *fmt, va_list ap);
extern int __isoc99_vfscanf(void *stream, const char *fmt, va_list ap);
extern long strtol(const char *nptr, char **endptr, int base) __asm__("strtol");
extern unsigned long strtoul(const char *nptr, char **endptr, int base)
    __asm__("strtoul");
extern long long strtoll(const char *nptr, char **endptr, int base)
    __asm__("strtoll");
extern unsigned long long strtoull(const char *nptr, char **endptr, int base)
    __asm__("strtoull");

int __wrap___isoc23_sscanf(const char *str, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int r = __isoc99_vsscanf(str, fmt, ap);
  va_end(ap);
  return r;
}

int __wrap___isoc23_vsscanf(const char *str, const char *fmt, va_list ap) {
  return __isoc99_vsscanf(str, fmt, ap);
}

int __wrap___isoc23_fscanf(void *stream, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int r = __isoc99_vfscanf(stream, fmt, ap);
  va_end(ap);
  return r;
}

long __wrap___isoc23_strtol(const char *nptr, char **endptr, int base) {
  return strtol(nptr, endptr, base);
}

unsigned long __wrap___isoc23_strtoul(const char *nptr, char **endptr,
                                      int base) {
  return strtoul(nptr, endptr, base);
}

long long __wrap___isoc23_strtoll(const char *nptr, char **endptr, int base) {
  return strtoll(nptr, endptr, base);
}

unsigned long long __wrap___isoc23_strtoull(const char *nptr, char **endptr,
                                            int base) {
  return strtoull(nptr, endptr, base);
}

intmax_t __wrap___isoc23_strtoimax(const char *nptr, char **endptr, int base) {
  return (intmax_t)strtoll(nptr, endptr, base);
}

uintmax_t __wrap___isoc23_strtoumax(const char *nptr, char **endptr, int base) {
  return (uintmax_t)strtoull(nptr, endptr, base);
}

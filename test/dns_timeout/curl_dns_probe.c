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
 * P40-3 (TosFuse test/dns_timeout/curl_dns_probe.c):
 * 3-mode DNS timeout & curl_easy_cleanup isolation probe (`ok`, `udp-drop`,
 * `tcp-hang`). Emits machine-readable JSON reporting:
 *   - ares_version (non-null iff libcurl was compiled against c-ares)
 *   - async_dns (1 iff CURL_VERSION_ASYNCHDNS is set)
 *   - curl_code, perform_ms, cleanup_ms, total_ms
 * Verifies anti-curl#4852 bound: `cleanup_ms <= 2000` even under hostile
 * TC=1 -> TCP:53 hang or UDP packet drop.
 */
#include <curl/curl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t monotonic_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static size_t discard_write_cb(void *ptr, size_t size, size_t nmemb,
                               void *userdata) {
  (void)ptr;
  (void)userdata;
  return size * nmemb;
}

int main(int argc, char **argv) {
  const char *mode = (argc > 1) ? argv[1] : "ok";
  const char *url = (argc > 2) ? argv[2] : "http://tc1-stall-probe.invalid:9000/";
  long timeout_ms = (argc > 3) ? strtol(argv[3], NULL, 10) : 2000L;
  if (timeout_ms <= 0) timeout_ms = 2000L;

  curl_global_init(CURL_GLOBAL_DEFAULT);
  const curl_version_info_data *vi = curl_version_info(CURLVERSION_NOW);
  const char *ares_ver = (vi && vi->ares) ? vi->ares : NULL;
  int async_dns = (vi && (vi->features & CURL_VERSION_ASYNCHDNS)) ? 1 : 0;

  CURL *easy = curl_easy_init();
  if (!easy) {
    fprintf(stderr, "curl_easy_init failed\n");
    curl_global_cleanup();
    return 2;
  }

  curl_easy_setopt(easy, CURLOPT_URL, url);
  curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS, timeout_ms);
  curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, timeout_ms);
  curl_easy_setopt(easy, CURLOPT_DNS_CACHE_TIMEOUT, 0L);
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, discard_write_cb);

  uint64_t t0 = monotonic_ms();
  CURLcode cc = curl_easy_perform(easy);
  uint64_t t1 = monotonic_ms();
  curl_easy_cleanup(easy);
  uint64_t t2 = monotonic_ms();

  uint64_t perform_ms = (t1 >= t0) ? (t1 - t0) : 0;
  uint64_t cleanup_ms = (t2 >= t1) ? (t2 - t1) : 0;
  uint64_t total_ms = (t2 >= t0) ? (t2 - t0) : 0;

  printf("{\"mode\":\"%s\",\"ares_version\":%s%s%s,\"async_dns\":%d,"
         "\"curl_code\":%d,\"curl_error\":\"%s\",\"perform_ms\":%llu,"
         "\"cleanup_ms\":%llu,\"total_ms\":%llu}\n",
         mode,
         ares_ver ? "\"" : "", ares_ver ? ares_ver : "null", ares_ver ? "\"" : "",
         async_dns, (int)cc, curl_easy_strerror(cc),
         (unsigned long long)perform_ms,
         (unsigned long long)cleanup_ms,
         (unsigned long long)total_ms);

  curl_global_cleanup();
  if (strcmp(mode, "ok") == 0) {
    return (cc == CURLE_OK) ? 0 : 1;
  }
  /* For udp-drop / tcp-hang modes, require bounded cleanup <= 2000ms. */
  return (cleanup_ms <= 2000ULL) ? 0 : 3;
}

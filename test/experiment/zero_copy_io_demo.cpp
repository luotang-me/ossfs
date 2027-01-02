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

// Linux Zero-Copy Data Path Lab:
// Compares userspace pread/pwrite vs sendfile() vs splice() (kernel pipe) vs
// copy_file_range() vs mmap+memcpy — measuring throughput (MiB/s), user/sys CPU ms,
// and byte-exact integrity across selectable file & chunk sizes.
//
// Usage examples:
//   ./zero_copy_io_demo                              # Compare all 5 paths on 32 MiB file
//   ./zero_copy_io_demo --size-mb=128 --bs=1048576 --dir=/data00
//   ./zero_copy_io_demo --mode=splice --json

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

struct PathResult {
  std::string name;
  bool ok = false;
  bool skipped = false;
  std::string note;
  double mbps = 0.0;
  double wall_ms = 0.0;
  double user_ms = 0.0;
  double sys_ms = 0.0;
};

double tv_ms(const struct timeval &tv) {
  return static_cast<double>(tv.tv_sec) * 1000.0 + static_cast<double>(tv.tv_usec) / 1000.0;
}

uint64_t fnv1a_file(int fd, size_t total_bytes) {
  uint64_t h = 14695981039346656037ULL;
  std::vector<uint8_t> buf(256 * 1024);
  size_t off = 0;
  while (off < total_bytes) {
    size_t want = std::min(buf.size(), total_bytes - off);
    ssize_t n = ::pread(fd, buf.data(), want, static_cast<off_t>(off));
    if (n <= 0) return 0;
    for (ssize_t i = 0; i < n; ++i) {
      h ^= buf[static_cast<size_t>(i)];
      h *= 1099511628211ULL;
    }
    off += static_cast<size_t>(n);
  }
  return h;
}

PathResult run_path(const std::string &name, int src_fd, const std::string &dst_path,
                    size_t total_bytes, size_t bs, uint64_t expected_hash) {
  PathResult res;
  res.name = name;
  int dst_fd = ::open(dst_path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
  if (dst_fd < 0) {
    res.note = std::strerror(errno);
    return res;
  }

  struct rusage ru0 {}, ru1 {};
  ::getrusage(RUSAGE_SELF, &ru0);
  auto t0 = std::chrono::steady_clock::now();

  if (name == "pread_pwrite") {
    std::vector<char> buf(bs);
    size_t off = 0;
    while (off < total_bytes) {
      size_t want = std::min(bs, total_bytes - off);
      ssize_t rn = ::pread(src_fd, buf.data(), want, static_cast<off_t>(off));
      if (rn <= 0) break;
      ssize_t wn = ::pwrite(dst_fd, buf.data(), static_cast<size_t>(rn), static_cast<off_t>(off));
      if (wn != rn) break;
      off += static_cast<size_t>(wn);
    }
    res.ok = (off == total_bytes);
  } else if (name == "sendfile") {
    off_t off = 0;
    while (static_cast<size_t>(off) < total_bytes) {
      size_t want = std::min(bs, total_bytes - static_cast<size_t>(off));
      ssize_t n = ::sendfile(dst_fd, src_fd, &off, want);
      if (n <= 0) {
        if (errno == EINVAL || errno == ENOSYS) res.skipped = true;
        res.note = std::strerror(errno);
        break;
      }
    }
    res.ok = (static_cast<size_t>(off) == total_bytes);
  } else if (name == "splice_pipe") {
#ifdef __linux__
    int pfd[2] = {-1, -1};
    if (::pipe(pfd) == 0) {
      (void)::fcntl(pfd[0], F_SETPIPE_SZ, 1024 * 1024);
      loff_t in_off = 0, out_off = 0;
      while (static_cast<size_t>(out_off) < total_bytes) {
        size_t want = std::min(bs, total_bytes - static_cast<size_t>(out_off));
        ssize_t n1 = ::splice(src_fd, &in_off, pfd[1], nullptr, want, SPLICE_F_MOVE);
        if (n1 <= 0) {
          res.note = std::strerror(errno);
          break;
        }
        ssize_t rem = n1;
        while (rem > 0) {
          ssize_t n2 = ::splice(pfd[0], nullptr, dst_fd, &out_off,
                                static_cast<size_t>(rem), SPLICE_F_MOVE);
          if (n2 <= 0) {
            res.note = std::strerror(errno);
            rem = -1;
            break;
          }
          rem -= n2;
        }
        if (rem < 0) break;
      }
      ::close(pfd[0]);
      ::close(pfd[1]);
      res.ok = (static_cast<size_t>(out_off) == total_bytes);
    }
#else
    res.skipped = true;
    res.note = "Linux only";
#endif
  } else if (name == "copy_file_range") {
#ifdef __linux__
    loff_t in_off = 0, out_off = 0;
    while (static_cast<size_t>(out_off) < total_bytes) {
      size_t want = std::min(bs, total_bytes - static_cast<size_t>(out_off));
      ssize_t n = ::copy_file_range(src_fd, &in_off, dst_fd, &out_off, want, 0);
      if (n <= 0) {
        if (errno == EXDEV || errno == ENOSYS || errno == EOPNOTSUPP) res.skipped = true;
        res.note = std::strerror(errno);
        break;
      }
    }
    res.ok = (static_cast<size_t>(out_off) == total_bytes);
#else
    res.skipped = true;
    res.note = "Linux only";
#endif
  } else if (name == "mmap_memcpy") {
    if (::ftruncate(dst_fd, static_cast<off_t>(total_bytes)) == 0) {
      void *sp = ::mmap(nullptr, total_bytes, PROT_READ, MAP_SHARED, src_fd, 0);
      void *dp = ::mmap(nullptr, total_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, dst_fd, 0);
      if (sp != MAP_FAILED && dp != MAP_FAILED) {
        std::memcpy(dp, sp, total_bytes);
        res.ok = true;
      }
      if (sp != MAP_FAILED) ::munmap(sp, total_bytes);
      if (dp != MAP_FAILED) ::munmap(dp, total_bytes);
    }
  }

  auto t1 = std::chrono::steady_clock::now();
  ::getrusage(RUSAGE_SELF, &ru1);
  res.wall_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
  res.user_ms = tv_ms(ru1.ru_utime) - tv_ms(ru0.ru_utime);
  res.sys_ms = tv_ms(ru1.ru_stime) - tv_ms(ru0.ru_stime);
  res.mbps = res.wall_ms > 0.0
                 ? (static_cast<double>(total_bytes) / (1024.0 * 1024.0)) / (res.wall_ms / 1000.0)
                 : 0.0;

  if (res.ok && fnv1a_file(dst_fd, total_bytes) != expected_hash) {
    res.ok = false;
    res.note = "hash mismatch";
  }

  ::close(dst_fd);
  (void)::unlink(dst_path.c_str());
  return res;
}

void print_usage(const char *prog) {
  std::cerr
      << "Usage: " << prog << " [OPTIONS]\n"
      << "\nOptions:\n"
      << "  --mode=MODE     all | pread_pwrite | sendfile | splice_pipe | copy_file_range | mmap_memcpy\n"
      << "  --dir=DIR       Working directory for temp files (default: /tmp)\n"
      << "  --size-mb=N     Transfer size in MiB (default: 32)\n"
      << "  --bs=BYTES      Chunk size per syscall (default: 1048576)\n"
      << "  --json          Emit JSON output\n"
      << "  -h, --help      Show this help\n";
}

}  // namespace

int main(int argc, char **argv) {
  std::string mode = "all";
  std::string dir = "/tmp";
  size_t size_mb = 32;
  size_t bs = 1024 * 1024;
  bool as_json = false;

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "-h" || arg == "--help") {
      print_usage(argv[0]);
      return 0;
    } else if (arg.rfind("--mode=", 0) == 0) {
      mode = arg.substr(7);
    } else if (arg.rfind("--dir=", 0) == 0) {
      dir = arg.substr(6);
    } else if (arg.rfind("--size-mb=", 0) == 0) {
      size_mb = std::max<size_t>(1, std::strtoull(arg.substr(10).c_str(), nullptr, 10));
    } else if (arg.rfind("--bs=", 0) == 0) {
      bs = std::max<size_t>(4096, std::strtoull(arg.substr(5).c_str(), nullptr, 10));
    } else if (arg == "--json") {
      as_json = true;
    } else {
      std::cerr << "Unknown option: " << arg << "\n";
      print_usage(argv[0]);
      return 1;
    }
  }

  const size_t total_bytes = size_mb * 1024ULL * 1024ULL;
  const std::string src_path = dir + "/ossfs2_zc_src_" + std::to_string(::getpid()) + ".dat";
  const std::string dst_path = dir + "/ossfs2_zc_dst_" + std::to_string(::getpid()) + ".dat";

  int src_fd = ::open(src_path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
  if (src_fd < 0) {
    std::cerr << "open(" << src_path << ") failed: " << std::strerror(errno) << "\n";
    return 1;
  }
  std::vector<uint8_t> chunk(1024 * 1024);
  for (size_t i = 0; i < chunk.size(); ++i) chunk[i] = static_cast<uint8_t>((i * 37 + 11) & 0xFF);
  for (size_t off = 0; off < total_bytes; off += chunk.size()) {
    chunk[0] = static_cast<uint8_t>((off >> 20) & 0xFF);
    size_t n = std::min(chunk.size(), total_bytes - off);
    if (::pwrite(src_fd, chunk.data(), n, static_cast<off_t>(off)) != static_cast<ssize_t>(n)) {
      ::close(src_fd);
      (void)::unlink(src_path.c_str());
      return 1;
    }
  }
  const uint64_t expected_hash = fnv1a_file(src_fd, total_bytes);

  std::vector<std::string> modes;
  if (mode == "all") {
    modes = {"pread_pwrite", "sendfile", "splice_pipe", "copy_file_range", "mmap_memcpy"};
  } else {
    modes = {mode};
  }

  if (!as_json) {
    std::printf("Zero-Copy I/O Lab | size=%zu MiB | bs=%zu B | dir=%s\n",
                size_mb, bs, dir.c_str());
    std::printf("  %-18s %-8s %10s %10s %10s %10s\n",
                "Path", "Status", "MiB/s", "Wall(ms)", "User(ms)", "Sys(ms)");
  }

  int failures = 0;
  for (const auto &m : modes) {
    auto r = run_path(m, src_fd, dst_path, total_bytes, bs, expected_hash);
    if (!r.ok && !r.skipped) ++failures;
    if (as_json) {
      std::cout << std::fixed << std::setprecision(2)
                << "{\"path\":\"" << r.name << "\",\"ok\":" << (r.ok ? "true" : "false")
                << ",\"skipped\":" << (r.skipped ? "true" : "false")
                << ",\"mbps\":" << r.mbps << ",\"wall_ms\":" << r.wall_ms
                << ",\"user_ms\":" << r.user_ms << ",\"sys_ms\":" << r.sys_ms << "}\n";
    } else {
      std::printf("  %-18s %-8s %10.1f %10.2f %10.2f %10.2f %s\n",
                  r.name.c_str(), r.ok ? "PASS" : (r.skipped ? "SKIP" : "FAIL"),
                  r.mbps, r.wall_ms, r.user_ms, r.sys_ms, r.note.c_str());
    }
  }

  ::close(src_fd);
  (void)::unlink(src_path.c_str());
  return failures == 0 ? 0 : 1;
}

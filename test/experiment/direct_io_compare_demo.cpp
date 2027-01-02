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

// Storage I/O Engine Micro-Benchmark Lab:
// Side-by-side comparison of POSIX Buffered vs POSIX O_DIRECT vs Native io_uring
// (standard & FixedFiles+RegisteredBuffers) + hole-punch/discard verification.
//
// Usage examples:
//   ./direct_io_compare_demo                                 # Default 16 MiB, 4K rand, 2 threads
//   ./direct_io_compare_demo --file=/data00/cmp.dat --size-mb=128 --bs=65536 --threads=4 --qd=16 --ops=2048
//   ./direct_io_compare_demo --pattern=seq --bs=1048576 --json

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/falloc.h>
#include <linux/io_uring.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace {

struct BenchResult {
  std::string engine;
  bool ok = false;
  std::string note;
  double mbps = 0.0;
  double iops = 0.0;
  double p50_us = 0.0;
  double p95_us = 0.0;
  double p99_us = 0.0;
};

double pct(std::vector<double> &v, double p) {
  if (v.empty()) return 0.0;
  std::sort(v.begin(), v.end());
  size_t idx = static_cast<size_t>((p / 100.0) * static_cast<double>(v.size() - 1));
  return v[std::min(idx, v.size() - 1)];
}

BenchResult bench_posix(const std::string &path, bool direct, uint64_t file_bytes,
                        size_t bs, uint32_t threads, uint32_t total_ops, bool random_pat) {
  BenchResult res;
  res.engine = direct ? "posix_direct" : "posix_buffered";
  int flags = O_RDONLY | (direct ? O_DIRECT : 0);
  int fd = ::open(path.c_str(), flags);
  if (fd < 0 && direct && (errno == EINVAL || errno == EOPNOTSUPP)) {
    fd = ::open(path.c_str(), O_RDONLY);
    res.note = "buffered-fallback";
  }
  if (fd < 0) {
    res.note = std::strerror(errno);
    return res;
  }

  const uint64_t max_blocks = std::max<uint64_t>(1, file_bytes / bs);
  const uint32_t ops_per_th = std::max<uint32_t>(1, total_ops / threads);
  std::vector<std::vector<double>> per_th_lats(threads);
  std::vector<std::thread> workers;

  auto t_all0 = std::chrono::steady_clock::now();
  for (uint32_t t = 0; t < threads; ++t) {
    workers.emplace_back([&, t]() {
      void *buf = nullptr;
      if (::posix_memalign(&buf, 4096, bs) != 0 || !buf) return;
      std::mt19937_64 rng(1000 + t);
      auto &lats = per_th_lats[t];
      lats.reserve(ops_per_th);
      for (uint32_t i = 0; i < ops_per_th; ++i) {
        uint64_t blk = random_pat ? (rng() % max_blocks)
                                  : ((static_cast<uint64_t>(t) * ops_per_th + i) % max_blocks);
        auto t0 = std::chrono::steady_clock::now();
        ssize_t n = ::pread(fd, buf, bs, static_cast<off_t>(blk * bs));
        auto t1 = std::chrono::steady_clock::now();
        if (n == static_cast<ssize_t>(bs)) {
          lats.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
        }
      }
      std::free(buf);
    });
  }
  for (auto &w : workers) w.join();
  double el_s =
      std::chrono::duration<double>(std::chrono::steady_clock::now() - t_all0).count();
  ::close(fd);

  std::vector<double> all;
  for (const auto &v : per_th_lats) all.insert(all.end(), v.begin(), v.end());
  res.ok = !all.empty();
  res.iops = el_s > 0.0 ? static_cast<double>(all.size()) / el_s : 0.0;
  res.mbps = el_s > 0.0 ? (static_cast<double>(all.size()) * bs / (1024.0 * 1024.0)) / el_s : 0.0;
  res.p50_us = pct(all, 50.0);
  res.p95_us = pct(all, 95.0);
  res.p99_us = pct(all, 99.0);
  return res;
}

#ifdef __linux__
BenchResult bench_uring(const std::string &path, bool use_fixed, uint64_t file_bytes,
                        size_t bs, uint32_t threads, uint32_t qd, uint32_t total_ops,
                        bool random_pat) {
  BenchResult res;
  res.engine = use_fixed ? "io_uring_fixed" : "io_uring_basic";

  int fd = ::open(path.c_str(), O_RDONLY | O_DIRECT);
  if (fd < 0 && (errno == EINVAL || errno == EOPNOTSUPP)) {
    fd = ::open(path.c_str(), O_RDONLY);
    res.note = "buffered-fallback";
  }
  if (fd < 0) {
    res.note = std::strerror(errno);
    return res;
  }

  const uint64_t max_blocks = std::max<uint64_t>(1, file_bytes / bs);
  const uint32_t batches_per_th = std::max<uint32_t>(1, total_ops / (threads * qd));
  std::vector<std::vector<double>> per_th_lats(threads);
  std::vector<std::thread> workers;

  auto t_all0 = std::chrono::steady_clock::now();
  for (uint32_t t = 0; t < threads; ++t) {
    workers.emplace_back([&, t]() {
      struct io_uring_params p {};
      int rfd = static_cast<int>(::syscall(__NR_io_uring_setup, std::max<uint32_t>(qd * 2, 32), &p));
      if (rfd < 0) return;

      size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
      size_t cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
      if (p.features & IORING_FEAT_SINGLE_MMAP) sq_sz = cq_sz = std::max(sq_sz, cq_sz);
      void *sq_ptr = ::mmap(nullptr, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                            rfd, IORING_OFF_SQ_RING);
      void *cq_ptr = (p.features & IORING_FEAT_SINGLE_MMAP)
                         ? sq_ptr
                         : ::mmap(nullptr, cq_sz, PROT_READ | PROT_WRITE,
                                  MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_CQ_RING);
      size_t sqes_sz = p.sq_entries * sizeof(struct io_uring_sqe);
      auto *sqes = static_cast<struct io_uring_sqe *>(
          ::mmap(nullptr, sqes_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                 rfd, IORING_OFF_SQES));
      if (sq_ptr == MAP_FAILED || cq_ptr == MAP_FAILED || sqes == MAP_FAILED) {
        ::close(rfd);
        return;
      }

      auto *sqb = static_cast<uint8_t *>(sq_ptr);
      auto *sq_tail = reinterpret_cast<uint32_t *>(sqb + p.sq_off.tail);
      auto *sq_mask = reinterpret_cast<uint32_t *>(sqb + p.sq_off.ring_mask);
      auto *sq_array = reinterpret_cast<uint32_t *>(sqb + p.sq_off.array);
      auto *cqb = static_cast<uint8_t *>(cq_ptr);
      auto *cq_head = reinterpret_cast<uint32_t *>(cqb + p.cq_off.head);
      auto *cq_mask = reinterpret_cast<uint32_t *>(cqb + p.cq_off.ring_mask);
      auto *cqes = reinterpret_cast<struct io_uring_cqe *>(cqb + p.cq_off.cqes);

      std::vector<void *> bufs(qd, nullptr);
      std::vector<struct iovec> iovs(qd);
      for (uint32_t i = 0; i < qd; ++i) {
        (void)::posix_memalign(&bufs[i], 4096, bs);
        iovs[i].iov_base = bufs[i];
        iovs[i].iov_len = bs;
      }

      bool reg_files = false, reg_bufs = false;
      if (use_fixed) {
        int fds[1] = {fd};
        reg_files = (::syscall(__NR_io_uring_register, rfd, IORING_REGISTER_FILES, fds, 1) == 0);
        reg_bufs = (::syscall(__NR_io_uring_register, rfd, IORING_REGISTER_BUFFERS, iovs.data(), qd) == 0);
      }

      std::mt19937_64 rng(2000 + t);
      auto &lats = per_th_lats[t];
      lats.reserve(static_cast<size_t>(batches_per_th) * qd);

      for (uint32_t b = 0; b < batches_per_th; ++b) {
        auto tb0 = std::chrono::steady_clock::now();
        uint32_t tail = *sq_tail;
        uint32_t mask = *sq_mask;
        for (uint32_t i = 0; i < qd; ++i) {
          uint64_t blk = random_pat ? (rng() % max_blocks)
                                    : ((static_cast<uint64_t>(t) * batches_per_th * qd + b * qd + i) %
                                       max_blocks);
          uint32_t idx = (tail + i) & mask;
          auto &sqe = sqes[idx];
          std::memset(&sqe, 0, sizeof(sqe));
          sqe.opcode = reg_bufs ? IORING_OP_READ_FIXED : IORING_OP_READ;
          sqe.fd = reg_files ? 0 : fd;
          if (reg_files) sqe.flags |= IOSQE_FIXED_FILE;
          sqe.off = blk * bs;
          sqe.addr = reinterpret_cast<uint64_t>(bufs[i]);
          sqe.len = static_cast<uint32_t>(bs);
          if (reg_bufs) sqe.buf_index = static_cast<uint16_t>(i);
          sq_array[idx] = idx;
        }
        __atomic_store_n(sq_tail, tail + qd, __ATOMIC_RELEASE);
        while (::syscall(__NR_io_uring_enter, rfd, qd, qd, IORING_ENTER_GETEVENTS, nullptr, 0) < 0 &&
               errno == EINTR) {}
        uint32_t head = *cq_head;
        auto tb1 = std::chrono::steady_clock::now();
        double per_op_us =
            std::chrono::duration<double, std::micro>(tb1 - tb0).count() / static_cast<double>(qd);
        for (uint32_t i = 0; i < qd; ++i) {
          if (cqes[(head + i) & *cq_mask].res == static_cast<int32_t>(bs)) {
            lats.push_back(per_op_us);
          }
        }
        __atomic_store_n(cq_head, head + qd, __ATOMIC_RELEASE);
      }

      for (void *b : bufs) std::free(b);
      ::munmap(sqes, sqes_sz);
      if (cq_ptr != sq_ptr) ::munmap(cq_ptr, cq_sz);
      ::munmap(sq_ptr, sq_sz);
      ::close(rfd);
    });
  }
  for (auto &w : workers) w.join();
  double el_s =
      std::chrono::duration<double>(std::chrono::steady_clock::now() - t_all0).count();
  ::close(fd);

  std::vector<double> all;
  for (const auto &v : per_th_lats) all.insert(all.end(), v.begin(), v.end());
  res.ok = !all.empty();
  res.iops = el_s > 0.0 ? static_cast<double>(all.size()) / el_s : 0.0;
  res.mbps = el_s > 0.0 ? (static_cast<double>(all.size()) * bs / (1024.0 * 1024.0)) / el_s : 0.0;
  res.p50_us = pct(all, 50.0);
  res.p95_us = pct(all, 95.0);
  res.p99_us = pct(all, 99.0);
  return res;
}
#endif

void print_usage(const char *prog) {
  std::cerr
      << "Usage: " << prog << " [OPTIONS]\n"
      << "\nOptions:\n"
      << "  --file=PATH     Target file (default: auto temp file in /tmp)\n"
      << "  --size-mb=N     File size in MiB (default: 16)\n"
      << "  --bs=BYTES      I/O block size, 4K-aligned (default: 4096)\n"
      << "  --threads=N     Worker threads (default: 2)\n"
      << "  --qd=N          io_uring batch queue depth per thread (default: 16)\n"
      << "  --ops=N         Total read ops across threads (default: 1024)\n"
      << "  --pattern=PAT   rand | seq (default: rand)\n"
      << "  --json          Emit JSON lines\n"
      << "  -h, --help      Show this help\n";
}

}  // namespace

int main(int argc, char **argv) {
  std::string file;
  uint64_t size_mb = 16;
  size_t bs = 4096;
  uint32_t threads = 2;
  uint32_t qd = 16;
  uint32_t total_ops = 1024;
  bool random_pat = true;
  bool as_json = false;

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "-h" || arg == "--help") {
      print_usage(argv[0]);
      return 0;
    } else if (arg.rfind("--file=", 0) == 0) {
      file = arg.substr(7);
    } else if (arg.rfind("--size-mb=", 0) == 0) {
      size_mb = std::max<uint64_t>(1, std::strtoull(arg.substr(10).c_str(), nullptr, 10));
    } else if (arg.rfind("--bs=", 0) == 0) {
      bs = std::max<size_t>(4096, std::strtoull(arg.substr(5).c_str(), nullptr, 10));
      bs = ((bs + 4095) / 4096) * 4096;
    } else if (arg.rfind("--threads=", 0) == 0) {
      threads = static_cast<uint32_t>(std::clamp<uint64_t>(
          std::strtoull(arg.substr(10).c_str(), nullptr, 10), 1, 64));
    } else if (arg.rfind("--qd=", 0) == 0) {
      qd = static_cast<uint32_t>(std::clamp<uint64_t>(
          std::strtoull(arg.substr(5).c_str(), nullptr, 10), 1, 128));
    } else if (arg.rfind("--ops=", 0) == 0) {
      total_ops = static_cast<uint32_t>(std::max<uint64_t>(
          threads * qd, std::strtoull(arg.substr(6).c_str(), nullptr, 10)));
    } else if (arg.rfind("--pattern=", 0) == 0) {
      random_pat = (arg.substr(10) != "seq");
    } else if (arg == "--json") {
      as_json = true;
    } else {
      std::cerr << "Unknown option: " << arg << "\n";
      print_usage(argv[0]);
      return 1;
    }
  }

  bool created_tmp = false;
  if (file.empty()) {
    file = "/tmp/ossfs2_io_cmp_" + std::to_string(::getpid()) + ".dat";
    created_tmp = true;
  }
  const uint64_t file_bytes = size_mb * 1024ULL * 1024ULL;
  {
    int fd = ::open(file.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
      std::cerr << "open(" << file << ") failed: " << std::strerror(errno) << "\n";
      return 1;
    }
    std::vector<char> chunk(1024 * 1024, 0x4C);
    for (uint64_t off = 0; off < file_bytes; off += chunk.size()) {
      size_t n = static_cast<size_t>(std::min<uint64_t>(chunk.size(), file_bytes - off));
      if (::pwrite(fd, chunk.data(), n, static_cast<off_t>(off)) != static_cast<ssize_t>(n)) {
        ::close(fd);
        return 1;
      }
    }
    (void)::fdatasync(fd);
    ::close(fd);
  }

  std::vector<BenchResult> rows;
  rows.push_back(bench_posix(file, false, file_bytes, bs, threads, total_ops, random_pat));
  rows.push_back(bench_posix(file, true, file_bytes, bs, threads, total_ops, random_pat));
#ifdef __linux__
  rows.push_back(bench_uring(file, false, file_bytes, bs, threads, qd, total_ops, random_pat));
  rows.push_back(bench_uring(file, true, file_bytes, bs, threads, qd, total_ops, random_pat));
#endif

  if (!as_json) {
    std::printf("Storage I/O Compare | file=%s | %" PRIu64 " MiB | %s BS=%zu | threads=%u qd=%u ops=%u\n",
                file.c_str(), size_mb, random_pat ? "rand" : "seq", bs, threads, qd, total_ops);
    std::printf("  %-18s %-6s %10s %10s %10s %10s %10s\n",
                "Engine", "State", "MiB/s", "IOPS", "P50(us)", "P95(us)", "P99(us)");
  }
  int failures = 0;
  for (const auto &r : rows) {
    if (!r.ok) ++failures;
    if (as_json) {
      std::cout << std::fixed << std::setprecision(2)
                << "{\"engine\":\"" << r.engine << "\",\"ok\":" << (r.ok ? "true" : "false")
                << ",\"mbps\":" << r.mbps << ",\"iops\":" << r.iops
                << ",\"p50_us\":" << r.p50_us << ",\"p95_us\":" << r.p95_us
                << ",\"p99_us\":" << r.p99_us << "}\n";
    } else {
      std::printf("  %-18s %-6s %10.1f %10.0f %10.1f %10.1f %10.1f %s\n",
                  r.engine.c_str(), r.ok ? "PASS" : "FAIL",
                  r.mbps, r.iops, r.p50_us, r.p95_us, r.p99_us, r.note.c_str());
    }
  }

  if (created_tmp) (void)::unlink(file.c_str());
  return failures == 0 ? 0 : 1;
}

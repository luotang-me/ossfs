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

// FIEMAP / LBA / Sparse-Hole / Partition & LVM Extent Inspector Demo.
//
// Usage examples:
//   ./fiemap_example --demo                           # Auto-create sparse+punched demo file & inspect
//   ./fiemap_example /path/to/file1 /path/to/file2    # Inspect extents & partition/LBA mapping
//   ./fiemap_example --json /path/to/file             # JSON output for tooling
//   ./fiemap_example --lvm=vg0-lv0 /mnt/lvm/file      # Translate extents through dmsetup LVM table
//   ./fiemap_example --bench=10000 /path/to/file      # Micro-benchmark FS_IOC_FIEMAP latency
//   ./fiemap_example --create-demo=/tmp/a.dat --size-mb=16 --sparse

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/falloc.h>
#include <linux/fiemap.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <sys/vfs.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

constexpr uint64_t kSectorSize = 512;

struct BlockDevInfo {
  std::string dev_name;
  std::string dev_type;
  uint64_t start_sector = 0;  // Partition start LBA on parent disk (0 for whole disk)
};

struct DmSegment {
  std::string lv;
  uint64_t start_sec = 0;
  uint64_t len_sec = 0;
  std::string map_type;
  std::string dev_maj_min;
  uint64_t phys_offset_sec = 0;
};

struct ExtentSummary {
  uint64_t file_size = 0;
  uint64_t mapped_bytes = 0;
  uint64_t sparse_hole_bytes = 0;
  uint64_t unwritten_bytes = 0;
  uint64_t shared_bytes = 0;
  size_t extent_count = 0;
  size_t contiguous_runs = 0;
};

std::string json_escape(const std::string &s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (char c : s) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\n':
        out += "\\n";
        break;
      default:
        out.push_back(c);
        break;
    }
  }
  return out;
}

std::unordered_map<std::string, BlockDevInfo> scan_block_devices() {
  std::unordered_map<std::string, BlockDevInfo> result;
  const std::string base = "/sys/dev/block/";
  std::error_code ec;
  if (!std::filesystem::exists(base, ec)) return result;

  for (const auto &entry : std::filesystem::directory_iterator(base, ec)) {
    if (!entry.is_directory(ec)) continue;
    std::string maj_min = entry.path().filename().string();
    BlockDevInfo info;
    std::ifstream uev(entry.path() / "uevent");
    std::string line;
    while (std::getline(uev, line)) {
      if (line.rfind("DEVNAME=", 0) == 0) {
        info.dev_name = line.substr(8);
      } else if (line.rfind("DEVTYPE=", 0) == 0) {
        info.dev_type = line.substr(8);
      }
    }
    std::ifstream start_f(entry.path() / "start");
    if (start_f.is_open()) {
      start_f >> info.start_sector;
    }
    if (!info.dev_name.empty()) {
      result[maj_min] = std::move(info);
    }
  }
  return result;
}

std::vector<DmSegment> load_dm_table(const std::string &lv_filter) {
  std::vector<DmSegment> segments;
  if (lv_filter.empty()) return segments;

  const char *cmd = (::geteuid() == 0) ? "dmsetup table 2>/dev/null"
                                       : "sudo -n dmsetup table 2>/dev/null";
  FILE *pipe = ::popen(cmd, "r");
  if (!pipe) return segments;

  char buf[512];
  while (std::fgets(buf, sizeof(buf), pipe) != nullptr) {
    std::stringstream ss(buf);
    DmSegment seg;
    if (ss >> seg.lv >> seg.start_sec >> seg.len_sec >> seg.map_type >>
        seg.dev_maj_min >> seg.phys_offset_sec) {
      if (!seg.lv.empty() && seg.lv.back() == ':') seg.lv.pop_back();
      if (seg.lv == lv_filter) segments.push_back(std::move(seg));
    }
  }
  ::pclose(pipe);
  return segments;
}

std::string decode_fiemap_flags(uint32_t flags) {
#ifdef __linux__
  std::vector<const char *> names;
  if (flags & FIEMAP_EXTENT_LAST) names.push_back("LAST");
  if (flags & FIEMAP_EXTENT_UNKNOWN) names.push_back("UNKNOWN");
  if (flags & FIEMAP_EXTENT_DELALLOC) names.push_back("DELALLOC");
  if (flags & FIEMAP_EXTENT_ENCODED) names.push_back("ENCODED");
  if (flags & FIEMAP_EXTENT_NOT_ALIGNED) names.push_back("NOT_ALIGNED");
  if (flags & FIEMAP_EXTENT_DATA_INLINE) names.push_back("INLINE");
  if (flags & FIEMAP_EXTENT_DATA_TAIL) names.push_back("TAIL");
  if (flags & FIEMAP_EXTENT_UNWRITTEN) names.push_back("UNWRITTEN");
  if (flags & FIEMAP_EXTENT_MERGED) names.push_back("MERGED");
  if (flags & FIEMAP_EXTENT_SHARED) names.push_back("SHARED");
  if (names.empty()) return "NORMAL";
  std::string out;
  for (size_t i = 0; i < names.size(); ++i) {
    if (i > 0) out += "|";
    out += names[i];
  }
  return out;
#else
  (void)flags;
  return "UNSUPPORTED";
#endif
}

struct FiemapDeleter {
  void operator()(struct fiemap *p) const { std::free(p); }
};
using FiemapPtr = std::unique_ptr<struct fiemap, FiemapDeleter>;

FiemapPtr read_fiemap(int fd, bool sync_first, int *err_out) {
#ifndef __linux__
  if (err_out) *err_out = ENOTSUP;
  (void)fd;
  (void)sync_first;
  return nullptr;
#else
  FiemapPtr probe(static_cast<struct fiemap *>(std::calloc(1, sizeof(struct fiemap))));
  if (!probe) {
    if (err_out) *err_out = ENOMEM;
    return nullptr;
  }
  probe->fm_start = 0;
  probe->fm_length = ~0ULL;
  probe->fm_flags = sync_first ? FIEMAP_FLAG_SYNC : 0;
  probe->fm_extent_count = 0;

  if (::ioctl(fd, FS_IOC_FIEMAP, probe.get()) < 0) {
    if (err_out) *err_out = errno;
    return nullptr;
  }

  const uint32_t count = probe->fm_mapped_extents;
  const size_t total_sz =
      sizeof(struct fiemap) + static_cast<size_t>(count) * sizeof(struct fiemap_extent);
  FiemapPtr full(static_cast<struct fiemap *>(std::calloc(1, total_sz)));
  if (!full) {
    if (err_out) *err_out = ENOMEM;
    return nullptr;
  }
  full->fm_start = 0;
  full->fm_length = ~0ULL;
  full->fm_flags = sync_first ? FIEMAP_FLAG_SYNC : 0;
  full->fm_extent_count = count;

  if (count > 0 && ::ioctl(fd, FS_IOC_FIEMAP, full.get()) < 0) {
    if (err_out) *err_out = errno;
    return nullptr;
  }
  if (err_out) *err_out = 0;
  return full;
#endif
}

int create_demo_file(const std::string &path, uint64_t size_mb, bool sparse) {
  int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) {
    std::cerr << "Failed to create demo file " << path << ": " << std::strerror(errno) << "\n";
    return -errno;
  }
  const uint64_t total_bytes = std::max<uint64_t>(1, size_mb) * 1024ULL * 1024ULL;
  std::vector<char> chunk(256 * 1024, 'A');

  if (!sparse) {
    // Write full contiguous payload.
    uint64_t off = 0;
    while (off < total_bytes) {
      size_t n = static_cast<size_t>(std::min<uint64_t>(chunk.size(), total_bytes - off));
      if (::pwrite(fd, chunk.data(), n, static_cast<off_t>(off)) != static_cast<ssize_t>(n)) {
        int e = errno;
        ::close(fd);
        return -e;
      }
      off += n;
    }
  } else {
    // Create rich multi-extent layout: allocated regions + unwritten prealloc + punched holes!
    if (::ftruncate(fd, static_cast<off_t>(total_bytes)) != 0) {
      int e = errno;
      ::close(fd);
      return -e;
    }
    const uint64_t step = std::max<uint64_t>(512 * 1024, total_bytes / 8);
    for (uint64_t off = 0; off + chunk.size() <= total_bytes; off += step) {
      std::fill(chunk.begin(), chunk.end(), static_cast<char>('A' + ((off / step) % 26)));
      if (::pwrite(fd, chunk.data(), chunk.size(), static_cast<off_t>(off)) !=
          static_cast<ssize_t>(chunk.size())) {
        int e = errno;
        ::close(fd);
        return -e;
      }
    }
#ifdef __linux__
    // Allocate one unwritten extent near the tail (shows UNWRITTEN flag)
    if (total_bytes >= 2 * 1024 * 1024) {
      (void)::fallocate(fd, FALLOC_FL_KEEP_SIZE, static_cast<off_t>(total_bytes - 1024 * 1024),
                        512 * 1024);
      // Punch a 128 KiB hole inside the first written chunk (shows extent splitting)
      (void)::fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 64 * 1024, 128 * 1024);
    }
#endif
  }

  (void)::fdatasync(fd);
  ::close(fd);
  return 0;
}

double percentile(std::vector<double> &v, double p) {
  if (v.empty()) return 0.0;
  std::sort(v.begin(), v.end());
  size_t idx = static_cast<size_t>((p / 100.0) * static_cast<double>(v.size() - 1));
  return v[std::min(idx, v.size() - 1)];
}

void print_usage(const char *prog) {
  std::cerr
      << "Usage: " << prog << " [OPTIONS] [FILE ...]\n"
      << "\nOptions:\n"
      << "  --demo                 Create temporary sparse/hole-punched file, inspect, and clean up\n"
      << "  --create-demo=PATH     Create demo file at PATH (kept on disk) and inspect it\n"
      << "  --size-mb=N            Demo file size in MiB (default: 4)\n"
      << "  --sparse / --dense     Demo layout: sparse+holes+unwritten (default) or dense contiguous\n"
      << "  --lvm=LV_NAME          Optional LVM logical volume name for dmsetup physical LBA mapping\n"
      << "  --no-sync              Omit FIEMAP_FLAG_SYNC when querying extents\n"
      << "  --bench=ITERS          Benchmark FS_IOC_FIEMAP ioctl latency for ITERS iterations\n"
      << "  --json                 Emit machine-readable JSON output\n"
      << "  -h, --help             Show this help\n";
}

void inspect_file(const std::string &path,
                  const std::unordered_map<std::string, BlockDevInfo> &devs,
                  const std::vector<DmSegment> &dm_segs,
                  bool sync_first,
                  bool as_json,
                  uint64_t bench_iters) {
  int fd = ::open(path.c_str(), O_RDONLY);
  if (fd < 0) {
    std::cerr << "Cannot open " << path << ": " << std::strerror(errno) << "\n";
    return;
  }
  struct stat st {};
  if (::fstat(fd, &st) != 0) {
    std::cerr << "fstat failed on " << path << ": " << std::strerror(errno) << "\n";
    ::close(fd);
    return;
  }

  std::string dev_key =
      std::to_string(major(st.st_dev)) + ":" + std::to_string(minor(st.st_dev));
  BlockDevInfo bdev;
  auto dit = devs.find(dev_key);
  if (dit != devs.end()) {
    bdev = dit->second;
  } else {
    bdev.dev_name = "dev(" + dev_key + ")";
    bdev.dev_type = "virtual/tmpfs";
  }

  int err = 0;
  FiemapPtr fm = read_fiemap(fd, sync_first, &err);
  if (!fm) {
    std::cerr << "FS_IOC_FIEMAP failed on " << path << ": " << std::strerror(err)
              << " (note: tmpfs/overlayfs may not support FIEMAP)\n";
    ::close(fd);
    return;
  }

  ExtentSummary sum;
  sum.file_size = static_cast<uint64_t>(st.st_size);
  sum.extent_count = fm->fm_mapped_extents;

  struct Row {
    uint32_t idx;
    uint64_t logical_bytes;
    uint64_t phys_bytes;
    uint64_t length_bytes;
    uint32_t flags;
    std::string dev_name;
    std::string dev_type;
    uint64_t disk_lba_sec;
    bool has_disk_lba;
  };
  std::vector<Row> rows;
  rows.reserve(fm->fm_mapped_extents);

  uint64_t prev_phys_end = 0;
  uint64_t prev_log_end = 0;
  for (uint32_t i = 0; i < fm->fm_mapped_extents; ++i) {
    const auto &e = fm->fm_extents[i];
    sum.mapped_bytes += e.fe_length;
#ifdef __linux__
    if (e.fe_flags & FIEMAP_EXTENT_UNWRITTEN) sum.unwritten_bytes += e.fe_length;
    if (e.fe_flags & FIEMAP_EXTENT_SHARED) sum.shared_bytes += e.fe_length;
#endif
    if (i == 0 || e.fe_physical != prev_phys_end || e.fe_logical != prev_log_end) {
      ++sum.contiguous_runs;
    }
    prev_phys_end = e.fe_physical + e.fe_length;
    prev_log_end = e.fe_logical + e.fe_length;

    Row r{};
    r.idx = i;
    r.logical_bytes = e.fe_logical;
    r.phys_bytes = e.fe_physical;
    r.length_bytes = e.fe_length;
    r.flags = e.fe_flags;
    r.dev_name = bdev.dev_name;
    r.dev_type = bdev.dev_type;

    const uint64_t phys_sec = e.fe_physical / kSectorSize;
    const uint64_t len_sec = e.fe_length / kSectorSize;
    if (!dm_segs.empty()) {
      for (const auto &seg : dm_segs) {
        if (phys_sec >= seg.start_sec &&
            phys_sec + len_sec <= seg.start_sec + seg.len_sec) {
          r.disk_lba_sec = seg.phys_offset_sec + (phys_sec - seg.start_sec);
          r.has_disk_lba = true;
          auto pdit = devs.find(seg.dev_maj_min);
          if (pdit != devs.end()) {
            r.dev_name = pdit->second.dev_name;
            r.dev_type = pdit->second.dev_type;
          } else {
            r.dev_name = seg.dev_maj_min;
          }
          break;
        }
      }
    } else if (dit != devs.end()) {
      r.disk_lba_sec = bdev.start_sector + phys_sec;
      r.has_disk_lba = true;
    }
    rows.push_back(std::move(r));
  }
  if (sum.file_size > sum.mapped_bytes) {
    sum.sparse_hole_bytes = sum.file_size - sum.mapped_bytes;
  }

  double bench_p50_us = 0.0, bench_p95_us = 0.0, bench_p99_us = 0.0, bench_ops_s = 0.0;
  if (bench_iters > 0) {
    std::vector<double> lats;
    lats.reserve(static_cast<size_t>(bench_iters));
    auto t_start = std::chrono::steady_clock::now();
    for (uint64_t it = 0; it < bench_iters; ++it) {
      auto t0 = std::chrono::steady_clock::now();
      auto f = read_fiemap(fd, sync_first, nullptr);
      auto t1 = std::chrono::steady_clock::now();
      if (!f) break;
      lats.push_back(
          std::chrono::duration<double, std::micro>(t1 - t0).count());
    }
    double total_s =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start).count();
    bench_ops_s = total_s > 0.0 ? static_cast<double>(lats.size()) / total_s : 0.0;
    bench_p50_us = percentile(lats, 50.0);
    bench_p95_us = percentile(lats, 95.0);
    bench_p99_us = percentile(lats, 99.0);
  }

  ::close(fd);

  if (as_json) {
    std::cout << "{\"file\":\"" << json_escape(path) << "\""
              << ",\"dev\":\"" << json_escape(bdev.dev_name) << "\""
              << ",\"dev_type\":\"" << json_escape(bdev.dev_type) << "\""
              << ",\"file_size\":" << sum.file_size
              << ",\"mapped_bytes\":" << sum.mapped_bytes
              << ",\"sparse_hole_bytes\":" << sum.sparse_hole_bytes
              << ",\"unwritten_bytes\":" << sum.unwritten_bytes
              << ",\"extent_count\":" << sum.extent_count
              << ",\"contiguous_runs\":" << sum.contiguous_runs;
    if (bench_iters > 0) {
      std::cout << std::fixed << std::setprecision(2)
                << ",\"bench\":{\"iters\":" << bench_iters
                << ",\"ops_per_sec\":" << bench_ops_s
                << ",\"p50_us\":" << bench_p50_us
                << ",\"p95_us\":" << bench_p95_us
                << ",\"p99_us\":" << bench_p99_us << "}";
    }
    std::cout << ",\"extents\":[";
    for (size_t i = 0; i < rows.size(); ++i) {
      if (i > 0) std::cout << ",";
      const auto &r = rows[i];
      std::cout << "{\"id\":" << r.idx
                << ",\"logical\":" << r.logical_bytes
                << ",\"physical\":" << r.phys_bytes
                << ",\"length\":" << r.length_bytes
                << ",\"disk_lba_sec\":" << (r.has_disk_lba ? r.disk_lba_sec : 0)
                << ",\"flags\":\"" << decode_fiemap_flags(r.flags) << "\"}";
    }
    std::cout << "]}\n";
    return;
  }

  const double sparse_pct =
      sum.file_size > 0
          ? 100.0 * static_cast<double>(sum.sparse_hole_bytes) / static_cast<double>(sum.file_size)
          : 0.0;
  std::printf("File: %s\n", path.c_str());
  std::printf("  Device      : %s (%s, maj:min=%s, part_start_lba=%" PRIu64 ")\n",
              bdev.dev_name.c_str(), bdev.dev_type.c_str(), dev_key.c_str(), bdev.start_sector);
  std::printf("  Size        : %" PRIu64 " B (mapped=%" PRIu64 " B, holes=%" PRIu64
              " B [%.1f%%], unwritten=%" PRIu64 " B)\n",
              sum.file_size, sum.mapped_bytes, sum.sparse_hole_bytes, sparse_pct,
              sum.unwritten_bytes);
  std::printf("  Extents     : %zu (contiguous runs=%zu)\n",
              sum.extent_count, sum.contiguous_runs);
  std::printf("  %-4s %-14s %-14s %-12s %-14s %-14s %s\n",
              "#", "Logical(B)", "Physical(B)", "Length(B)", "DiskLBA(512B)",
              "DevName", "Flags");
  for (const auto &r : rows) {
    std::printf("  %-4u %-14" PRIu64 " %-14" PRIu64 " %-12" PRIu64 " %-14" PRIu64 " %-14s %s\n",
                r.idx, r.logical_bytes, r.phys_bytes, r.length_bytes,
                r.has_disk_lba ? r.disk_lba_sec : uint64_t{0}, r.dev_name.c_str(),
                decode_fiemap_flags(r.flags).c_str());
  }
  if (bench_iters > 0) {
    std::printf("  FIEMAP Bench: %" PRIu64 " iters | %.0f ioctl/s | P50=%.2f us P95=%.2f us P99=%.2f us\n",
                bench_iters, bench_ops_s, bench_p50_us, bench_p95_us, bench_p99_us);
  }
}

}  // namespace

int main(int argc, char **argv) {
  bool auto_demo = false;
  bool sparse_demo = true;
  bool sync_first = true;
  bool as_json = false;
  uint64_t demo_size_mb = 4;
  uint64_t bench_iters = 0;
  std::string create_demo_path;
  std::string lvm_name;
  std::vector<std::string> files;

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "-h" || arg == "--help") {
      print_usage(argv[0]);
      return 0;
    } else if (arg == "--demo") {
      auto_demo = true;
    } else if (arg.rfind("--create-demo=", 0) == 0) {
      create_demo_path = arg.substr(14);
    } else if (arg.rfind("--size-mb=", 0) == 0) {
      demo_size_mb = std::strtoull(arg.substr(10).c_str(), nullptr, 10);
    } else if (arg == "--sparse") {
      sparse_demo = true;
    } else if (arg == "--dense") {
      sparse_demo = false;
    } else if (arg.rfind("--lvm=", 0) == 0) {
      lvm_name = arg.substr(6);
    } else if (arg == "--no-sync") {
      sync_first = false;
    } else if (arg.rfind("--bench=", 0) == 0) {
      bench_iters = std::strtoull(arg.substr(8).c_str(), nullptr, 10);
    } else if (arg == "--json") {
      as_json = true;
    } else if (!arg.empty() && arg[0] != '-') {
      files.push_back(arg);
    } else {
      std::cerr << "Unknown option: " << arg << "\n";
      print_usage(argv[0]);
      return 1;
    }
  }

  std::string temp_demo_file;
  if (files.empty() && create_demo_path.empty()) {
    auto_demo = true;
  }
  if (!create_demo_path.empty()) {
    if (create_demo_file(create_demo_path, demo_size_mb, sparse_demo) != 0) return 1;
    files.push_back(create_demo_path);
  } else if (auto_demo) {
    std::string base_dir = "/tmp";
#ifdef __linux__
    struct statfs sfs {};
    if (::statfs("/tmp", &sfs) == 0 &&
        static_cast<unsigned long>(sfs.f_type) == TMPFS_MAGIC) {
      // tmpfs does not support FS_IOC_FIEMAP; prefer current directory if on a real FS
      struct statfs cwd_sfs {};
      if (::statfs(".", &cwd_sfs) == 0 &&
          static_cast<unsigned long>(cwd_sfs.f_type) != TMPFS_MAGIC) {
        base_dir = ".";
      }
    }
#endif
    temp_demo_file =
        base_dir + "/.ossfs2_fiemap_demo_" + std::to_string(::getpid()) + ".dat";
    if (create_demo_file(temp_demo_file, demo_size_mb, sparse_demo) != 0) return 1;
    files.push_back(temp_demo_file);
  }

  auto devs = scan_block_devices();
  auto dm_segs = load_dm_table(lvm_name);

  for (const auto &f : files) {
    inspect_file(f, devs, dm_segs, sync_first, as_json, bench_iters);
  }

  if (!temp_demo_file.empty()) {
    (void)::unlink(temp_demo_file.c_str());
  }
  return 0;
}

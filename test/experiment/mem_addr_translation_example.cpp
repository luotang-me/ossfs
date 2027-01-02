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

// Virtual-to-Physical Address, Page Residency (mincore), POSIX SHM, HugePage,
// and DMA Physical-Contiguity Inspector Demo.
// Works dynamically on both 4 KiB (x86_64) and 64 KiB (ARM64) Linux kernels!
//
// Usage examples:
//   ./mem_addr_translation_example                         # Run all modes (heap/mmap/shm/thp/hugetlb)
//   ./mem_addr_translation_example --mode=shm --size-kb=256 --mlock
//   ./mem_addr_translation_example --mode=thp --size-kb=4096 --json
//   ./mem_addr_translation_example --pid=1234 --vaddr=0x7f0000001000 --pages=4

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

constexpr uint64_t kPagemapEntrySize = 8;

struct PageInfo {
  uintptr_t vaddr = 0;
  uint64_t pfn = 0;
  uint64_t paddr = 0;
  bool present = false;
  bool swapped = false;
  bool file_or_shared = false;
  bool soft_dirty = false;
  bool exclusive = false;
  bool mincore_resident = false;
};

struct BufferReport {
  std::string label;
  uintptr_t base_va = 0;
  size_t length = 0;
  size_t page_size = 0;
  size_t total_pages = 0;
  size_t present_pages = 0;
  size_t resident_pages = 0;
  size_t non_zero_pfn_pages = 0;
  size_t phys_contiguous_runs = 0;
  bool mlocked = false;
  std::vector<PageInfo> pages;
};

size_t detect_page_size() {
  long ps = ::sysconf(_SC_PAGESIZE);
  return ps > 0 ? static_cast<size_t>(ps) : 4096;
}

unsigned detect_page_shift(size_t page_size) {
  unsigned shift = 0;
  while ((static_cast<size_t>(1) << shift) < page_size) ++shift;
  return shift;
}

int inspect_range(pid_t pid, uintptr_t vaddr, size_t length, bool use_mincore,
                  const std::string &label, bool mlocked, BufferReport *out) {
  const size_t ps = detect_page_size();
  const unsigned pshift = detect_page_shift(ps);
  const uintptr_t aligned_va = vaddr & ~(static_cast<uintptr_t>(ps) - 1);
  const size_t offset_in_first = static_cast<size_t>(vaddr - aligned_va);
  const size_t total_pages = (offset_in_first + length + ps - 1) / ps;

  out->label = label;
  out->base_va = vaddr;
  out->length = length;
  out->page_size = ps;
  out->total_pages = total_pages;
  out->mlocked = mlocked;
  out->pages.clear();
  out->pages.reserve(total_pages);

  std::vector<unsigned char> mc(total_pages, 0);
  bool have_mincore = false;
  if (use_mincore && pid == 0) {
    if (::mincore(reinterpret_cast<void *>(aligned_va), total_pages * ps,
                  mc.data()) == 0) {
      have_mincore = true;
    }
  }

  std::string pm_path =
      (pid == 0) ? "/proc/self/pagemap"
                 : ("/proc/" + std::to_string(pid) + "/pagemap");
  int pm_fd = ::open(pm_path.c_str(), O_RDONLY);
  if (pm_fd < 0) return -errno;

  uint64_t prev_pfn = 0;
  bool have_prev_pfn = false;

  for (size_t i = 0; i < total_pages; ++i) {
    const uintptr_t page_va = aligned_va + i * ps;
    const uint64_t file_off = (static_cast<uint64_t>(page_va) >> pshift) * kPagemapEntrySize;
    uint64_t entry = 0;
    ssize_t n = ::pread(pm_fd, &entry, sizeof(entry), static_cast<off_t>(file_off));
    PageInfo pi{};
    pi.vaddr = (i == 0) ? vaddr : page_va;
    pi.mincore_resident = have_mincore && ((mc[i] & 1u) != 0);
    if (pi.mincore_resident) ++out->resident_pages;

    if (n == static_cast<ssize_t>(sizeof(entry))) {
      pi.present = ((entry >> 63) & 1ULL) != 0;
      pi.swapped = ((entry >> 62) & 1ULL) != 0;
      pi.file_or_shared = ((entry >> 61) & 1ULL) != 0;
      pi.exclusive = ((entry >> 56) & 1ULL) != 0;
      pi.soft_dirty = ((entry >> 55) & 1ULL) != 0;
      if (pi.present) {
        ++out->present_pages;
        pi.pfn = entry & ((1ULL << 55) - 1);
        if (pi.pfn != 0) {
          ++out->non_zero_pfn_pages;
          const size_t in_pg = (i == 0) ? offset_in_first : 0;
          pi.paddr = (pi.pfn << pshift) + in_pg;
          if (!have_prev_pfn || pi.pfn != prev_pfn + 1) {
            ++out->phys_contiguous_runs;
          }
          prev_pfn = pi.pfn;
          have_prev_pfn = true;
        }
      }
    }
    out->pages.push_back(pi);
  }
  ::close(pm_fd);
  return 0;
}

void print_report(const BufferReport &rep, bool as_json, size_t max_rows) {
  if (as_json) {
    std::printf(
        "{\"mode\":\"%s\",\"base_va\":\"0x%" PRIxPTR "\",\"length\":%zu,"
        "\"page_size\":%zu,\"total_pages\":%zu,\"present_pages\":%zu,"
        "\"resident_pages\":%zu,\"non_zero_pfn_pages\":%zu,"
        "\"phys_contiguous_runs\":%zu,\"mlocked\":%s}\n",
        rep.label.c_str(), rep.base_va, rep.length, rep.page_size,
        rep.total_pages, rep.present_pages, rep.resident_pages,
        rep.non_zero_pfn_pages, rep.phys_contiguous_runs,
        rep.mlocked ? "true" : "false");
    return;
  }

  std::printf("\n[%s] VA=0x%" PRIxPTR " len=%zu B | page_size=%zu B | pages=%zu "
              "(present=%zu, mincore=%zu, mlock=%s)\n",
              rep.label.c_str(), rep.base_va, rep.length, rep.page_size,
              rep.total_pages, rep.present_pages, rep.resident_pages,
              rep.mlocked ? "on" : "off");
  if (rep.present_pages > 0 && rep.non_zero_pfn_pages == 0) {
    std::printf("  (PFN=0: kernel hides PFNs without CAP_SYS_ADMIN; present/mincore flags remain accurate)\n");
  } else if (rep.non_zero_pfn_pages > 0) {
    std::printf("  DMA Contiguity: %zu physically contiguous PFN run(s) across %zu mapped page(s)\n",
                rep.phys_contiguous_runs, rep.non_zero_pfn_pages);
  }

  const size_t show = std::min(rep.pages.size(), max_rows);
  std::printf("  %-4s %-18s %-12s %-18s %s\n", "#", "VirtAddr", "PFN", "PhysAddr", "Flags");
  for (size_t i = 0; i < show; ++i) {
    const auto &p = rep.pages[i];
    std::string fl;
    if (p.present) fl += "PRESENT ";
    if (p.mincore_resident) fl += "MINCORE ";
    if (p.file_or_shared) fl += "SHARED/FILE ";
    if (p.exclusive) fl += "EXCL ";
    if (p.soft_dirty) fl += "DIRTY ";
    if (p.swapped) fl += "SWAP ";
    if (fl.empty()) fl = "UNMAPPED/LAZY";
    std::printf("  %-4zu 0x%016" PRIxPTR " %-12" PRIu64 " 0x%016" PRIx64 " %s\n",
                i, p.vaddr, p.pfn, p.paddr, fl.c_str());
  }
  if (rep.pages.size() > show) {
    std::printf("  ... (%zu more pages omitted; pass --max-rows=N to view more)\n",
                rep.pages.size() - show);
  }
}

void run_heap_mode(size_t bytes, bool want_mlock, bool as_json, size_t max_rows) {
  const size_t ps = detect_page_size();
  void *buf = nullptr;
  if (::posix_memalign(&buf, ps, bytes) != 0 || !buf) {
    std::cerr << "[heap] posix_memalign failed\n";
    return;
  }
  std::memset(buf, 0x41, bytes);
  bool locked = want_mlock && (::mlock(buf, bytes) == 0);
  BufferReport rep;
  inspect_range(0, reinterpret_cast<uintptr_t>(buf), bytes, true, "heap(posix_memalign)",
                locked, &rep);
  print_report(rep, as_json, max_rows);
  if (locked) ::munlock(buf, bytes);
  std::free(buf);
}

void run_mmap_mode(size_t bytes, bool want_mlock, bool as_json, size_t max_rows) {
  void *p = ::mmap(nullptr, bytes, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) {
    std::cerr << "[mmap] mmap failed: " << std::strerror(errno) << "\n";
    return;
  }
  // 1. Before touch: demonstrates Linux demand paging (0 present pages)
  BufferReport before;
  inspect_range(0, reinterpret_cast<uintptr_t>(p), bytes, true, "mmap(before-touch/lazy)",
                false, &before);
  print_report(before, as_json, max_rows);

  // 2. Touch every page -> physical frames allocated
  const size_t ps = detect_page_size();
  auto *cp = static_cast<volatile char *>(p);
  for (size_t off = 0; off < bytes; off += ps) cp[off] = static_cast<char>(off & 0xFF);
  bool locked = want_mlock && (::mlock(p, bytes) == 0);

  BufferReport after;
  inspect_range(0, reinterpret_cast<uintptr_t>(p), bytes, true, "mmap(after-touch)",
                locked, &after);
  print_report(after, as_json, max_rows);
  if (locked) ::munlock(p, bytes);
  ::munmap(p, bytes);
}

void run_shm_mode(size_t bytes, bool want_mlock, bool as_json, size_t max_rows) {
  std::string name = "/ossfs2_mem_demo_" + std::to_string(::getpid());
  int fd = ::shm_open(name.c_str(), O_RDWR | O_CREAT | O_EXCL, 0600);
  if (fd < 0) {
    std::cerr << "[shm] shm_open failed: " << std::strerror(errno) << "\n";
    return;
  }
  if (::ftruncate(fd, static_cast<off_t>(bytes)) != 0) {
    ::close(fd);
    ::shm_unlink(name.c_str());
    return;
  }
  void *p = ::mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (p != MAP_FAILED) {
    std::memset(p, 0x5B, bytes);
    bool locked = want_mlock && (::mlock(p, bytes) == 0);
    BufferReport rep;
    inspect_range(0, reinterpret_cast<uintptr_t>(p), bytes, true, "posix_shm(/dev/shm)",
                  locked, &rep);
    print_report(rep, as_json, max_rows);
    if (locked) ::munlock(p, bytes);
    ::munmap(p, bytes);
  }
  ::close(fd);
  ::shm_unlink(name.c_str());
}

void run_thp_mode(size_t bytes, bool want_mlock, bool as_json, size_t max_rows) {
  const size_t sz = std::max<size_t>(bytes, 2 * 1024 * 1024);
  void *p = ::mmap(nullptr, sz, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) return;
#ifdef MADV_HUGEPAGE
  (void)::madvise(p, sz, MADV_HUGEPAGE);
#endif
  std::memset(p, 0x7E, sz);
  bool locked = want_mlock && (::mlock(p, sz) == 0);
  BufferReport rep;
  inspect_range(0, reinterpret_cast<uintptr_t>(p), sz, true, "thp(MADV_HUGEPAGE)",
                locked, &rep);
  print_report(rep, as_json, max_rows);
  if (locked) ::munlock(p, sz);
  ::munmap(p, sz);
}

void run_hugetlb_mode(bool as_json, size_t max_rows) {
#ifdef MAP_HUGETLB
  const size_t sz = 2 * 1024 * 1024;
  void *p = ::mmap(nullptr, sz, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0);
  if (p == MAP_FAILED) {
    if (!as_json) {
      std::printf("\n[hugetlb] SKIP | MAP_HUGETLB unavailable (%s; configure vm.nr_hugepages > 0)\n",
                  std::strerror(errno));
    }
    return;
  }
  std::memset(p, 0x99, sz);
  BufferReport rep;
  inspect_range(0, reinterpret_cast<uintptr_t>(p), sz, true, "hugetlb(MAP_HUGETLB 2MiB)",
                false, &rep);
  print_report(rep, as_json, max_rows);
  ::munmap(p, sz);
#else
  (void)as_json;
  (void)max_rows;
#endif
}

void print_usage(const char *prog) {
  std::cerr
      << "Usage: " << prog << " [OPTIONS]\n"
      << "\nOptions:\n"
      << "  --mode=MODE      heap | mmap | shm | thp | hugetlb | all (default: all)\n"
      << "  --size-kb=N      Buffer size in KiB (default: 64)\n"
      << "  --mlock          Attempt mlock() on allocated buffers\n"
      << "  --max-rows=N     Max per-page rows to print per buffer (default: 8)\n"
      << "  --pid=PID        Inspect external process /proc/<PID>/pagemap (pair with --vaddr)\n"
      << "  --vaddr=HEX      Hex virtual address to inspect (e.g. 0x7f1234000000)\n"
      << "  --pages=N        Number of pages to inspect with --pid/--vaddr (default: 4)\n"
      << "  --json           Emit JSON summary per buffer\n"
      << "  -h, --help       Show this help\n";
}

}  // namespace

int main(int argc, char **argv) {
  std::string mode = "all";
  size_t size_kb = 64;
  size_t max_rows = 8;
  bool want_mlock = false;
  bool as_json = false;
  pid_t ext_pid = 0;
  uintptr_t ext_vaddr = 0;
  size_t ext_pages = 4;

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "-h" || arg == "--help") {
      print_usage(argv[0]);
      return 0;
    } else if (arg.rfind("--mode=", 0) == 0) {
      mode = arg.substr(7);
    } else if (arg.rfind("--size-kb=", 0) == 0) {
      size_kb = std::max<size_t>(4, std::strtoull(arg.substr(10).c_str(), nullptr, 10));
    } else if (arg.rfind("--max-rows=", 0) == 0) {
      max_rows = std::max<size_t>(1, std::strtoull(arg.substr(11).c_str(), nullptr, 10));
    } else if (arg == "--mlock") {
      want_mlock = true;
    } else if (arg == "--json") {
      as_json = true;
    } else if (arg.rfind("--pid=", 0) == 0) {
      ext_pid = static_cast<pid_t>(std::strtol(arg.substr(6).c_str(), nullptr, 10));
    } else if (arg.rfind("--vaddr=", 0) == 0) {
      ext_vaddr = static_cast<uintptr_t>(std::strtoull(arg.substr(8).c_str(), nullptr, 0));
    } else if (arg.rfind("--pages=", 0) == 0) {
      ext_pages = std::max<size_t>(1, std::strtoull(arg.substr(8).c_str(), nullptr, 10));
    } else {
      std::cerr << "Unknown option: " << arg << "\n";
      print_usage(argv[0]);
      return 1;
    }
  }

  const size_t ps = detect_page_size();
  const size_t bytes = ((size_kb * 1024 + ps - 1) / ps) * ps;

  if (!as_json) {
    std::printf("System page_size=%zu B (PAGE_SHIFT=%u) | euid=%u\n",
                ps, detect_page_shift(ps), static_cast<unsigned>(::geteuid()));
  }

  if (ext_vaddr != 0) {
    BufferReport rep;
    int rc = inspect_range(ext_pid, ext_vaddr, ext_pages * ps, false,
                           "external_va", false, &rep);
    if (rc != 0) {
      std::cerr << "Failed to inspect /proc pagemap: " << std::strerror(-rc) << "\n";
      return 1;
    }
    print_report(rep, as_json, max_rows);
    return 0;
  }

  if (mode == "all" || mode == "heap") run_heap_mode(bytes, want_mlock, as_json, max_rows);
  if (mode == "all" || mode == "mmap") run_mmap_mode(bytes, want_mlock, as_json, max_rows);
  if (mode == "all" || mode == "shm") run_shm_mode(bytes, want_mlock, as_json, max_rows);
  if (mode == "all" || mode == "thp") run_thp_mode(bytes, want_mlock, as_json, max_rows);
  if (mode == "all" || mode == "hugetlb") run_hugetlb_mode(as_json, max_rows);
  return 0;
}

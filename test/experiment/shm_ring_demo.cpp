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

// Cross-Process POSIX SHM + flock Handoff + Lock-Free SPSC Ring +
// Hardware-Accelerated Castagnoli CRC32C Demo.
// Mirrors core primitives used in OSSFS2's L1 SHM Cache Engine & USRBIO Ring.
//
// Usage examples:
//   ./shm_ring_demo                                     # Self-contained fork() cross-process demo + HW CRC32C bench
//   ./shm_ring_demo --msgs=50000 --payload=4096 --verify-crc
//   ./shm_ring_demo --role=producer --name=/my_ring --msgs=10000
//   ./shm_ring_demo --role=consumer --name=/my_ring --msgs=10000
//   ./shm_ring_demo --crc-bench-mb=256                  # Benchmark SW vs HW Castagnoli CRC32C (GiB/s)

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__x86_64__) && defined(__SSE4_2__)
#include <nmmintrin.h>
#endif
#if defined(__aarch64__) && defined(__linux__)
#include <asm/hwcap.h>
#include <sys/auxv.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

// Software Castagnoli CRC32C (poly 0x82F63B78)
uint32_t crc32c_sw(const void *data, size_t len, uint32_t init = 0) {
  static const auto kTable = []() {
    std::vector<uint32_t> t(256);
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (int k = 0; k < 8; ++k) {
        c = (c & 1u) ? (0x82F63B78u ^ (c >> 1)) : (c >> 1);
      }
      t[i] = c;
    }
    return t;
  }();
  uint32_t crc = ~init;
  const auto *p = static_cast<const uint8_t *>(data);
  for (size_t i = 0; i < len; ++i) {
    crc = kTable[(crc ^ p[i]) & 0xFFu] ^ (crc >> 8);
  }
  return ~crc;
}

uint32_t crc32c_hw(const void *data, size_t len, uint32_t init = 0) {
#if defined(__x86_64__) && defined(__SSE4_2__)
  uint64_t crc = ~static_cast<uint64_t>(init);
  const auto *p = static_cast<const uint8_t *>(data);
  while (len >= 8) {
    uint64_t v;
    std::memcpy(&v, p, 8);
    crc = _mm_crc32_u64(crc, v);
    p += 8;
    len -= 8;
  }
  uint32_t c32 = static_cast<uint32_t>(crc);
  while (len > 0) {
    c32 = _mm_crc32_u8(c32, *p++);
    --len;
  }
  return ~c32;
#elif defined(__aarch64__) && defined(__linux__) && defined(__ARM_FEATURE_CRC32)
  static const bool has_hw = (::getauxval(AT_HWCAP) & HWCAP_CRC32) != 0;
  if (!has_hw) return crc32c_sw(data, len, init);
  uint32_t crc = ~init;
  const auto *p = static_cast<const uint8_t *>(data);
  while (len >= 8) {
    uint64_t v;
    std::memcpy(&v, p, 8);
    crc = __builtin_aarch64_crc32cx(crc, v);
    p += 8;
    len -= 8;
  }
  while (len > 0) {
    crc = __builtin_aarch64_crc32cb(crc, *p++);
    --len;
  }
  return ~crc;
#else
  return crc32c_sw(data, len, init);
#endif
}

struct alignas(64) ShmRingHeader {
  static constexpr uint64_t kMagic = 0x4F53533252494E47ULL;  // "OSS2RING"
  uint64_t magic;
  uint32_t slot_count;
  uint32_t slot_stride;
  uint32_t payload_bytes;
  uint32_t verify_crc;
  alignas(64) std::atomic<uint64_t> prod_tail;
  alignas(64) std::atomic<uint64_t> cons_head;
  alignas(64) std::atomic<uint32_t> consumer_ready;
};

struct SlotMeta {
  uint64_t seq;
  uint32_t len;
  uint32_t crc32c;
};

void run_crc_bench(size_t mb) {
  const size_t bytes = mb * 1024ULL * 1024ULL;
  std::vector<uint8_t> buf(bytes);
  for (size_t i = 0; i < bytes; ++i) buf[i] = static_cast<uint8_t>((i * 131 + 17) & 0xFF);

  // RFC 3720 standard vector check: "123456789" -> 0xE3069283
  const char vec[] = "123456789";
  uint32_t v_sw = crc32c_sw(vec, 9);
  uint32_t v_hw = crc32c_hw(vec, 9);
  if (v_sw != 0xE3069283u || v_hw != 0xE3069283u) {
    std::cerr << "[crc32c] FAIL vector mismatch sw=0x" << std::hex << v_sw
              << " hw=0x" << v_hw << std::dec << "\n";
    return;
  }

  auto t0 = std::chrono::steady_clock::now();
  uint32_t c_sw = crc32c_sw(buf.data(), bytes);
  double s_sw = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();

  auto t1 = std::chrono::steady_clock::now();
  uint32_t c_hw = crc32c_hw(buf.data(), bytes);
  double s_hw = std::chrono::duration<double>(std::chrono::steady_clock::now() - t1).count();

  // Bit-rot detection check
  buf[bytes / 2] ^= 0x01u;
  uint32_t c_corrupt = crc32c_hw(buf.data(), bytes);

  std::printf("[crc32c] PASS | %zu MiB | SW=%.2f GiB/s | HW=%.2f GiB/s (%.1fx) | "
              "match=%s | bitrot_detected=%s\n",
              mb, (static_cast<double>(mb) / 1024.0) / s_sw,
              (static_cast<double>(mb) / 1024.0) / s_hw,
              s_sw / std::max(s_hw, 1e-9),
              (c_sw == c_hw) ? "yes" : "NO",
              (c_corrupt != c_hw) ? "yes" : "NO");
}

int run_producer(ShmRingHeader *hdr, uint8_t *slots_base, uint64_t msgs) {
  while (hdr->consumer_ready.load(std::memory_order_acquire) == 0) {
    std::this_thread::yield();
  }
  const uint32_t mask = hdr->slot_count - 1;
  const uint32_t plen = hdr->payload_bytes;
  std::vector<uint8_t> pattern(plen);
  for (uint32_t i = 0; i < plen; ++i) pattern[i] = static_cast<uint8_t>((i * 29) & 0xFF);

  auto t0 = std::chrono::steady_clock::now();
  for (uint64_t seq = 0; seq < msgs; ++seq) {
    while (hdr->prod_tail.load(std::memory_order_relaxed) -
               hdr->cons_head.load(std::memory_order_acquire) >=
           hdr->slot_count) {
      std::this_thread::yield();
    }
    uint8_t *slot = slots_base + static_cast<size_t>(seq & mask) * hdr->slot_stride;
    auto *meta = reinterpret_cast<SlotMeta *>(slot);
    uint8_t *payload = slot + sizeof(SlotMeta);
    pattern[0] = static_cast<uint8_t>(seq & 0xFF);
    pattern[plen - 1] = static_cast<uint8_t>((seq >> 8) & 0xFF);
    std::memcpy(payload, pattern.data(), plen);
    meta->seq = seq;
    meta->len = plen;
    meta->crc32c = hdr->verify_crc ? crc32c_hw(payload, plen) : 0;
    hdr->prod_tail.store(seq + 1, std::memory_order_release);
  }
  double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  double mbps = (static_cast<double>(msgs) * plen / (1024.0 * 1024.0)) / el;
  std::printf("[producer] PASS | sent %" PRIu64 " msgs (%u B each) in %.3fs -> %.1f MiB/s (%.0f msg/s)\n",
              msgs, plen, el, mbps, static_cast<double>(msgs) / el);
  return 0;
}

int run_consumer(ShmRingHeader *hdr, uint8_t *slots_base, uint64_t msgs) {
  hdr->consumer_ready.store(1, std::memory_order_release);
  const uint32_t mask = hdr->slot_count - 1;
  uint64_t crc_errors = 0;
  uint64_t seq_errors = 0;

  auto t0 = std::chrono::steady_clock::now();
  for (uint64_t expect = 0; expect < msgs; ++expect) {
    while (hdr->prod_tail.load(std::memory_order_acquire) <= expect) {
      std::this_thread::yield();
    }
    const uint8_t *slot = slots_base + static_cast<size_t>(expect & mask) * hdr->slot_stride;
    const auto *meta = reinterpret_cast<const SlotMeta *>(slot);
    const uint8_t *payload = slot + sizeof(SlotMeta);
    if (meta->seq != expect || payload[0] != static_cast<uint8_t>(expect & 0xFF)) {
      ++seq_errors;
    }
    if (hdr->verify_crc) {
      if (crc32c_hw(payload, meta->len) != meta->crc32c) ++crc_errors;
    }
    hdr->cons_head.store(expect + 1, std::memory_order_release);
  }
  double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  double mbps = (static_cast<double>(msgs) * hdr->payload_bytes / (1024.0 * 1024.0)) / el;
  std::printf("[consumer] %s | recv %" PRIu64 " msgs in %.3fs -> %.1f MiB/s | seq_err=%" PRIu64
              " crc_err=%" PRIu64 "\n",
              (seq_errors == 0 && crc_errors == 0) ? "PASS" : "FAIL",
              msgs, el, mbps, seq_errors, crc_errors);
  return (seq_errors == 0 && crc_errors == 0) ? 0 : 1;
}

void print_usage(const char *prog) {
  std::cerr
      << "Usage: " << prog << " [OPTIONS]\n"
      << "\nOptions:\n"
      << "  --role=ROLE       self (fork 2 procs, default) | producer | consumer\n"
      << "  --name=SHM_NAME   POSIX SHM object name (default: /ossfs2_shm_ring_<pid>)\n"
      << "  --slots=N         Ring slot count, power of 2 (default: 256)\n"
      << "  --payload=BYTES   Bytes per message (default: 4096)\n"
      << "  --msgs=N          Number of messages to transfer (default: 20000)\n"
      << "  --verify-crc      Compute & verify HW Castagnoli CRC32C on every slot (default: on)\n"
      << "  --no-crc          Disable per-slot CRC32C\n"
      << "  --crc-bench-mb=N  Run standalone SW vs HW CRC32C throughput benchmark (default: 32 MiB)\n"
      << "  -h, --help        Show this help\n";
}

}  // namespace

int main(int argc, char **argv) {
  std::string role = "self";
  std::string shm_name = "/ossfs2_shm_ring_" + std::to_string(::getpid());
  uint32_t slots = 256;
  uint32_t payload = 4096;
  uint64_t msgs = 20000;
  bool verify_crc = true;
  size_t crc_bench_mb = 32;

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "-h" || arg == "--help") {
      print_usage(argv[0]);
      return 0;
    } else if (arg.rfind("--role=", 0) == 0) {
      role = arg.substr(7);
    } else if (arg.rfind("--name=", 0) == 0) {
      shm_name = arg.substr(7);
      if (!shm_name.empty() && shm_name[0] != '/') shm_name = "/" + shm_name;
    } else if (arg.rfind("--slots=", 0) == 0) {
      uint32_t s = static_cast<uint32_t>(std::strtoul(arg.substr(8).c_str(), nullptr, 10));
      slots = 1;
      while (slots < s && slots < 65536) slots <<= 1;
    } else if (arg.rfind("--payload=", 0) == 0) {
      payload = static_cast<uint32_t>(std::clamp<uint64_t>(
          std::strtoull(arg.substr(10).c_str(), nullptr, 10), 16, 1024 * 1024));
    } else if (arg.rfind("--msgs=", 0) == 0) {
      msgs = std::max<uint64_t>(1, std::strtoull(arg.substr(7).c_str(), nullptr, 10));
    } else if (arg == "--verify-crc") {
      verify_crc = true;
    } else if (arg == "--no-crc") {
      verify_crc = false;
    } else if (arg.rfind("--crc-bench-mb=", 0) == 0) {
      crc_bench_mb = std::strtoull(arg.substr(15).c_str(), nullptr, 10);
    } else {
      std::cerr << "Unknown option: " << arg << "\n";
      print_usage(argv[0]);
      return 1;
    }
  }

  if (crc_bench_mb > 0 && role == "self") {
    run_crc_bench(crc_bench_mb);
  }

  const uint32_t stride =
      static_cast<uint32_t>(((sizeof(SlotMeta) + payload + 63) / 64) * 64);
  const size_t total_bytes = sizeof(ShmRingHeader) + static_cast<size_t>(slots) * stride;

  int fd = ::shm_open(shm_name.c_str(), O_RDWR | O_CREAT, 0600);
  if (fd < 0) {
    std::cerr << "shm_open(" << shm_name << ") failed: " << std::strerror(errno) << "\n";
    return 1;
  }

  // Acquire exclusive flock during initialization (mirrors OSSFS2 hot-restart handoff)
  if (::flock(fd, LOCK_EX) != 0) {
    std::cerr << "flock failed: " << std::strerror(errno) << "\n";
    ::close(fd);
    return 1;
  }
  struct stat st {};
  ::fstat(fd, &st);
  const bool creator = (static_cast<size_t>(st.st_size) < total_bytes || role == "self");
  if (creator) {
    if (::ftruncate(fd, static_cast<off_t>(total_bytes)) != 0) {
      ::close(fd);
      return 1;
    }
  }

  void *base = ::mmap(nullptr, total_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (base == MAP_FAILED) {
    ::close(fd);
    return 1;
  }
  auto *hdr = static_cast<ShmRingHeader *>(base);
  if (creator || hdr->magic != ShmRingHeader::kMagic) {
    hdr->magic = ShmRingHeader::kMagic;
    hdr->slot_count = slots;
    hdr->slot_stride = stride;
    hdr->payload_bytes = payload;
    hdr->verify_crc = verify_crc ? 1 : 0;
    hdr->prod_tail.store(0, std::memory_order_relaxed);
    hdr->cons_head.store(0, std::memory_order_relaxed);
    hdr->consumer_ready.store(0, std::memory_order_release);
  }
  ::flock(fd, LOCK_UN);

  auto *slots_base = static_cast<uint8_t *>(base) + sizeof(ShmRingHeader);
  int rc = 0;

  if (role == "self") {
    pid_t pid = ::fork();
    if (pid < 0) {
      std::cerr << "fork failed\n";
      rc = 1;
    } else if (pid == 0) {
      int crc = run_consumer(hdr, slots_base, msgs);
      ::munmap(base, total_bytes);
      ::close(fd);
      _exit(crc);
    } else {
      rc = run_producer(hdr, slots_base, msgs);
      int wstatus = 0;
      ::waitpid(pid, &wstatus, 0);
      if (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) rc = 1;
    }
    ::shm_unlink(shm_name.c_str());
  } else if (role == "producer") {
    rc = run_producer(hdr, slots_base, msgs);
  } else if (role == "consumer") {
    rc = run_consumer(hdr, slots_base, msgs);
    ::shm_unlink(shm_name.c_str());
  } else {
    std::cerr << "Unknown --role=" << role << "\n";
    rc = 1;
  }

  ::munmap(base, total_bytes);
  ::close(fd);
  return rc;
}

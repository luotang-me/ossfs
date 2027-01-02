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

#include <fcntl.h>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "fs/tiered_cache/chain_builder.h"
#include "fs/tiered_cache/engine/admission_policy.h"
#include "fs/tiered_cache/engine/chunk_block_cache_engine.h"
#include "fs/tiered_cache/engine/sparse_file_cache_engine.h"
#include "fs/tiered_cache/engine/striped_chunk_block_engine.h"
#include "fs/tiered_cache/local_fs_tier.h"
#include "fs/tiered_cache/local_ssd_tier.h"
#include "fs/tiered_cache/remote_origin_tier.h"
#include "fs/tiered_cache/storage/io_engine_decorators.h"
#include "fs/tiered_cache/storage/io_uring_io_engine.h"
#include "fs/tiered_cache/storage/libaio_io_engine.h"
#include "fs/tiered_cache/storage/posix_io_engine.h"
#include "fs/tiered_cache/storage/spdk_io_engine.h"
#include "fs/tiered_cache/storage/storage_io_engine.h"
#include "oss/clouddrive/cd_oauth.h"

namespace OssFileSystem {
namespace tiered_cache {
namespace {

namespace fs = std::filesystem;

std::string make_temp_dir(const char *tag) {
  static std::atomic<uint64_t> seq{0};
  std::string dir = "/tmp/ossfs2_ioeng_" + std::string(tag) + "_" +
                    std::to_string(::getpid()) + "_" +
                    std::to_string(seq.fetch_add(1));
  std::error_code ec;
  fs::remove_all(dir, ec);
  fs::create_directories(dir, ec);
  return dir;
}

void cleanup_dir(const std::string &dir) {
  std::error_code ec;
  fs::remove_all(dir, ec);
}

std::string make_pattern_bytes(size_t len, uint8_t seed) {
  std::string out(len, '\0');
  for (size_t i = 0; i < len; ++i) {
    out[i] = static_cast<char>((seed * 31u + i * 17u + (i >> 8)) & 0xFFu);
  }
  return out;
}

TierCacheKey make_key(const std::string &path, const std::string &ver,
                      uint64_t file_size, uint64_t bs, uint64_t blk) {
  TierCacheKey k;
  k.scope = "test_scope";
  k.path = path;
  k.version = ver;
  k.file_size = file_size;
  k.block_size = bs;
  k.block_index = blk;
  return k;
}

// In-memory mock SPDK target for hermetic verification of SpdkIoEngine
// (DMA alignment enforcement, batched submission, completion polling,
// flush, unmap, and SpdkAlignedBufferPool reuse).
struct MockSpdkTarget {
  std::mutex mu;
  std::vector<uint8_t> disk;
  uint32_t block_size = 4096;
  struct PendingOp {
    storage::SpdkOps::CompletionFn cb = nullptr;
    void *ctx = nullptr;
    int status = 0;
  };
  std::vector<PendingOp> pending;
  std::atomic<uint64_t> dma_allocs{0};
  std::atomic<uint64_t> dma_frees{0};
  std::atomic<uint64_t> flushes{0};
  std::atomic<uint64_t> unmaps{0};
};

MockSpdkTarget *g_mock_spdk = nullptr;

void *mock_spdk_dma_zmalloc(size_t sz, size_t align, uint64_t *phys) {
  if (g_mock_spdk) g_mock_spdk->dma_allocs.fetch_add(1);
  if (phys) *phys = 0x100000ULL;
  void *p = nullptr;
  size_t a = std::max<size_t>(align, 4096);
  size_t r = ((sz + a - 1) / a) * a;
  if (::posix_memalign(&p, a, r) != 0) return nullptr;
  std::memset(p, 0, r);
  return p;
}

void mock_spdk_dma_free(void *ptr) {
  if (g_mock_spdk) g_mock_spdk->dma_frees.fetch_add(1);
  std::free(ptr);
}

int mock_spdk_open(const char * /*spec*/, uint32_t /*depth*/, void **h_out,
                   uint64_t *cap_out, uint32_t *bs_out) {
  if (!g_mock_spdk) return -ENODEV;
  *h_out = g_mock_spdk;
  *cap_out = g_mock_spdk->disk.size();
  *bs_out = g_mock_spdk->block_size;
  return 0;
}

void mock_spdk_close(void * /*h*/) {}

int mock_spdk_read(void *h, void *buf, uint64_t off, size_t len,
                   storage::SpdkOps::CompletionFn cb, void *ctx) {
  auto *t = static_cast<MockSpdkTarget *>(h);
  if ((off % t->block_size) != 0 || (len % t->block_size) != 0 ||
      (reinterpret_cast<uintptr_t>(buf) % t->block_size) != 0) {
    return -EINVAL;
  }
  std::lock_guard<std::mutex> lk(t->mu);
  if (off + len > t->disk.size()) return -ENOSPC;
  std::memcpy(buf, t->disk.data() + off, len);
  t->pending.push_back({cb, ctx, 0});
  return 0;
}

int mock_spdk_write(void *h, const void *buf, uint64_t off, size_t len,
                    storage::SpdkOps::CompletionFn cb, void *ctx) {
  auto *t = static_cast<MockSpdkTarget *>(h);
  if ((off % t->block_size) != 0 || (len % t->block_size) != 0 ||
      (reinterpret_cast<uintptr_t>(buf) % t->block_size) != 0) {
    return -EINVAL;
  }
  std::lock_guard<std::mutex> lk(t->mu);
  if (off + len > t->disk.size()) return -ENOSPC;
  std::memcpy(t->disk.data() + off, buf, len);
  t->pending.push_back({cb, ctx, 0});
  return 0;
}

int mock_spdk_flush(void *h, storage::SpdkOps::CompletionFn cb, void *ctx) {
  auto *t = static_cast<MockSpdkTarget *>(h);
  t->flushes.fetch_add(1);
  std::lock_guard<std::mutex> lk(t->mu);
  t->pending.push_back({cb, ctx, 0});
  return 0;
}

int mock_spdk_unmap(void *h, uint64_t off, uint64_t len,
                    storage::SpdkOps::CompletionFn cb, void *ctx) {
  auto *t = static_cast<MockSpdkTarget *>(h);
  t->unmaps.fetch_add(1);
  std::lock_guard<std::mutex> lk(t->mu);
  if (off < t->disk.size()) {
    size_t n = std::min<size_t>(len, t->disk.size() - static_cast<size_t>(off));
    std::memset(t->disk.data() + off, 0, n);
  }
  t->pending.push_back({cb, ctx, 0});
  return 0;
}

int mock_spdk_poll(void *h, uint32_t max_c) {
  auto *t = static_cast<MockSpdkTarget *>(h);
  std::vector<MockSpdkTarget::PendingOp> ready;
  {
    std::lock_guard<std::mutex> lk(t->mu);
    const size_t take = std::min<size_t>(max_c, t->pending.size());
    ready.assign(t->pending.begin(), t->pending.begin() + take);
    t->pending.erase(t->pending.begin(), t->pending.begin() + take);
  }
  for (auto &op : ready) {
    if (op.cb) op.cb(op.ctx, op.status);
  }
  return static_cast<int>(ready.size());
}

storage::SpdkOps make_mock_spdk_ops() {
  storage::SpdkOps ops;
  ops.dma_zmalloc = mock_spdk_dma_zmalloc;
  ops.dma_free = mock_spdk_dma_free;
  ops.open_target = mock_spdk_open;
  ops.close_target = mock_spdk_close;
  ops.submit_read = mock_spdk_read;
  ops.submit_write = mock_spdk_write;
  ops.submit_flush = mock_spdk_flush;
  ops.submit_unmap = mock_spdk_unmap;
  ops.poll_completions = mock_spdk_poll;
  return ops;
}

// 1. PosixFileIoEngine: buffered + direct + unaligned bounce + dup_posix_fd + discard
TEST(StorageIoEngineTest, PosixBufferedAndDirectUnalignedBounceAndDupFd) {
  const std::string dir = make_temp_dir("posix");

  for (auto kind : {storage::StorageIoEngineKind::kPosixBuffered,
                    storage::StorageIoEngineKind::kPosixDirect}) {
    storage::StorageIoEngineOptions opts;
    opts.kind = kind;
    opts.device_path = dir + "/dev_" + std::to_string(static_cast<int>(kind)) + ".dat";
    opts.capacity_bytes = 2ULL * 1024 * 1024;
    opts.direct_io = (kind == storage::StorageIoEngineKind::kPosixDirect);
    opts.allow_direct_io_fallback = true;

    storage::PosixFileIoEngine eng(opts);
    ASSERT_EQ(eng.init(), 0);
    ASSERT_TRUE(eng.is_open());
    EXPECT_GE(eng.capacity_bytes(), opts.capacity_bytes);

    // Aligned 64 KiB write & read
    const std::string payload = make_pattern_bytes(65536, 0x3A);
    ASSERT_EQ(eng.pwrite(0, 4096, payload.data(), payload.size()),
              static_cast<ssize_t>(payload.size()));
    std::string got(payload.size(), '\0');
    ASSERT_EQ(eng.pread(0, 4096, got.data(), got.size()),
              static_cast<ssize_t>(got.size()));
    EXPECT_EQ(got, payload);

    // Unaligned sub-block RMW write & unaligned read (exercises 4K bounce path)
    const std::string unaligned = "UNALIGNED_4K_BOUNCE_VERIFY_PAYLOAD_12345";
    ASSERT_EQ(eng.pwrite(0, 4096 + 137, unaligned.data(), unaligned.size()),
              static_cast<ssize_t>(unaligned.size()));
    std::string got_u(unaligned.size(), '\0');
    ASSERT_EQ(eng.pread(0, 4096 + 137, got_u.data(), got_u.size()),
              static_cast<ssize_t>(got_u.size()));
    EXPECT_EQ(got_u, unaligned);

    // Surrounding bytes in the same 4K page must remain untouched!
    char before_byte = 0;
    ASSERT_EQ(eng.pread(0, 4096 + 136, &before_byte, 1), 1);
    EXPECT_EQ(before_byte, payload[136]);

    // dup_posix_fd + fdatasync + discard
    int dup_fd = -1;
    ASSERT_EQ(eng.dup_posix_fd(0, &dup_fd), 0);
    ASSERT_GE(dup_fd, 0);
    ::close(dup_fd);
    EXPECT_EQ(eng.fdatasync(0), 0);
    EXPECT_EQ(eng.discard(0, 4096, 65536), 0);

    eng.close();
  }
  cleanup_dir(dir);
}

// 2. LibAioIoEngine: real kernel libaio batched multi-block I/O + eventfd
TEST(StorageIoEngineTest, LibAioBatchedReadWriteAndEventFd) {
  const std::string dir = make_temp_dir("libaio");

  storage::StorageIoEngineOptions opts;
  opts.kind = storage::StorageIoEngineKind::kLibAio;
  opts.device_path = dir + "/aio_cache.dat";
  opts.capacity_bytes = 4ULL * 1024 * 1024;
  opts.io_depth = 32;
  opts.num_queues = 2;
  opts.libaio_use_eventfd = true;
  opts.allow_direct_io_fallback = true;

  storage::LibAioIoEngine eng(opts);
  ASSERT_EQ(eng.init(), 0);
  ASSERT_TRUE(eng.is_open());

  constexpr size_t kBatch = 8;
  constexpr size_t kBlk = 65536;
  std::vector<storage::AlignedBufferGuard> wbufs;
  std::vector<storage::StorageIoRequest> wreqs(kBatch);
  std::atomic<int> done_cb{0};

  for (size_t i = 0; i < kBatch; ++i) {
    wbufs.emplace_back(eng.buffer_pool(), kBlk);
    ASSERT_TRUE(wbufs.back().valid());
    std::string pat = make_pattern_bytes(kBlk, static_cast<uint8_t>(i + 1));
    std::memcpy(wbufs.back().data(), pat.data(), kBlk);

    wreqs[i].op = storage::StorageIoRequest::Op::kWrite;
    wreqs[i].handle_id = 0;
    wreqs[i].offset = (i + 1) * kBlk;
    wreqs[i].buf = wbufs.back().data();
    wreqs[i].length = kBlk;
    wreqs[i].priority = storage::IoPriority::kAsyncWriteback;
    wreqs[i].on_done = [&](ssize_t r) {
      if (r == static_cast<ssize_t>(kBlk)) done_cb.fetch_add(1);
    };
  }
  ASSERT_EQ(eng.submit_batch(wreqs.data(), kBatch), static_cast<int>(kBatch));
  EXPECT_EQ(done_cb.load(), static_cast<int>(kBatch));

  // Batched read-back verification
  std::vector<storage::AlignedBufferGuard> rbufs;
  std::vector<storage::StorageIoRequest> rreqs(kBatch);
  for (size_t i = 0; i < kBatch; ++i) {
    rbufs.emplace_back(eng.buffer_pool(), kBlk);
    rreqs[i].op = storage::StorageIoRequest::Op::kRead;
    rreqs[i].handle_id = 0;
    rreqs[i].offset = (i + 1) * kBlk;
    rreqs[i].buf = rbufs.back().data();
    rreqs[i].length = kBlk;
  }
  ASSERT_EQ(eng.submit_batch(rreqs.data(), kBatch), static_cast<int>(kBatch));
  for (size_t i = 0; i < kBatch; ++i) {
    ASSERT_EQ(rreqs[i].result, static_cast<ssize_t>(kBlk));
    std::string expected = make_pattern_bytes(kBlk, static_cast<uint8_t>(i + 1));
    EXPECT_EQ(std::memcmp(rbufs[i].data(), expected.data(), kBlk), 0);
  }

  // Unaligned helper path over libaio
  const std::string msg = "libaio_unaligned_slice";
  ASSERT_EQ(eng.pwrite(0, 777, msg.data(), msg.size()),
            static_cast<ssize_t>(msg.size()));
  std::string out(msg.size(), '\0');
  ASSERT_EQ(eng.pread(0, 777, out.data(), out.size()),
            static_cast<ssize_t>(out.size()));
  EXPECT_EQ(out, msg);

  EXPECT_NE(eng.stats_json().find("\"engine\":\"libaio\""), std::string::npos);
  eng.close();
  cleanup_dir(dir);
}

// 3. IoUringIoEngine: native <linux/io_uring.h> batched SQE/CQE + FixedFiles + RegBufs
TEST(StorageIoEngineTest, IoUringNativeBatchedFixedFilesAndRegisteredBufs) {
  if (!storage::IoUringIoEngine::probe_supported()) {
    GTEST_SKIP() << "io_uring syscall disabled by kernel/seccomp in this environment";
  }
  const std::string dir = make_temp_dir("iouring");

  storage::StorageIoEngineOptions opts;
  opts.kind = storage::StorageIoEngineKind::kIoUring;
  opts.device_path = dir + "/uring_cache.dat";
  opts.capacity_bytes = 8ULL * 1024 * 1024;
  opts.io_depth = 32;
  opts.num_queues = 2;
  opts.io_uring_register_files = true;
  opts.io_uring_register_buffers = true;
  opts.io_uring_reg_buf_count = 4;
  opts.io_uring_reg_buf_size = 65536;
  opts.allow_direct_io_fallback = true;

  storage::IoUringIoEngine eng(opts);
  ASSERT_EQ(eng.init(), 0);
  ASSERT_TRUE(eng.is_open());
  EXPECT_TRUE(eng.fixed_files_active());

  // Allocate from registered fixed buffer pool & submit batched writes + reads
  constexpr size_t kBatch = 4;
  constexpr size_t kBlk = 65536;
  std::vector<storage::AlignedBufferGuard> bufs;
  std::vector<storage::StorageIoRequest> wreqs(kBatch);
  for (size_t i = 0; i < kBatch; ++i) {
    bufs.emplace_back(eng.buffer_pool(), kBlk);
    ASSERT_TRUE(bufs.back().valid());
    std::string pat = make_pattern_bytes(kBlk, static_cast<uint8_t>(0x50 + i));
    std::memcpy(bufs.back().data(), pat.data(), kBlk);

    wreqs[i].op = storage::StorageIoRequest::Op::kWrite;
    wreqs[i].handle_id = 0;
    wreqs[i].offset = (i + 2) * kBlk;
    wreqs[i].buf = bufs.back().data();
    wreqs[i].length = kBlk;
    wreqs[i].fixed_buf_index = bufs.back().fixed_buf_index();
  }
  ASSERT_EQ(eng.submit_batch(wreqs.data(), kBatch), static_cast<int>(kBatch));
  for (size_t i = 0; i < kBatch; ++i) {
    ASSERT_EQ(wreqs[i].result, static_cast<ssize_t>(kBlk));
  }

  // Clear buffers and read back via registered fixed buffers
  std::vector<storage::StorageIoRequest> rreqs(kBatch);
  for (size_t i = 0; i < kBatch; ++i) {
    std::memset(bufs[i].data(), 0, kBlk);
    rreqs[i].op = storage::StorageIoRequest::Op::kRead;
    rreqs[i].handle_id = 0;
    rreqs[i].offset = (i + 2) * kBlk;
    rreqs[i].buf = bufs[i].data();
    rreqs[i].length = kBlk;
    rreqs[i].fixed_buf_index = bufs[i].fixed_buf_index();
  }
  ASSERT_EQ(eng.submit_batch(rreqs.data(), kBatch), static_cast<int>(kBatch));
  for (size_t i = 0; i < kBatch; ++i) {
    ASSERT_EQ(rreqs[i].result, static_cast<ssize_t>(kBlk));
    std::string expected =
        make_pattern_bytes(kBlk, static_cast<uint8_t>(0x50 + i));
    EXPECT_EQ(std::memcmp(bufs[i].data(), expected.data(), kBlk), 0);
  }

  const std::string sj = eng.stats_json();
  EXPECT_NE(sj.find("\"engine\":\"io_uring\""), std::string::npos);
  if (eng.registered_bufs_active()) {
    EXPECT_EQ(sj.find("\"fixed_buf_ops\":0"), std::string::npos);
  }
  EXPECT_EQ(eng.fdatasync(0), 0);

  eng.close();
  cleanup_dir(dir);
}

// 4. SpdkIoEngine: injectable SpdkOps vtable + DMA pool + batched submit/poll + SpdkLoader safety
TEST(StorageIoEngineTest, SpdkMockVtableBatchedDmaAndLoaderSafety) {
  // Calling SpdkLoader::global() must never crash even when SPDK libs are absent.
  (void)storage::SpdkLoader::global().available();
  (void)storage::SpdkLoader::global().load_error();

  MockSpdkTarget mock;
  mock.disk.assign(4ULL * 1024 * 1024, 0);
  g_mock_spdk = &mock;

  storage::StorageIoEngineOptions opts;
  opts.kind = storage::StorageIoEngineKind::kSpdk;
  opts.device_path = "spdk:bdev:Nvme0n1";
  opts.io_depth = 32;
  auto spdk_ops = make_mock_spdk_ops();

  {
    storage::SpdkIoEngine eng(opts, &spdk_ops);
    ASSERT_EQ(eng.init(), 0);
    ASSERT_TRUE(eng.is_open());
    EXPECT_EQ(eng.capacity_bytes(), mock.disk.size());
    EXPECT_TRUE(eng.capabilities().requires_aligned_io);
    EXPECT_TRUE(eng.capabilities().supports_discard);

    // Batched DMA writes + reads via SpdkAlignedBufferPool
    constexpr size_t kBatch = 4;
    constexpr size_t kBlk = 32768;
    std::vector<storage::AlignedBufferGuard> bufs;
    std::vector<storage::StorageIoRequest> wreqs(kBatch);
    for (size_t i = 0; i < kBatch; ++i) {
      bufs.emplace_back(eng.buffer_pool(), kBlk);
      ASSERT_TRUE(bufs.back().valid());
      std::string pat = make_pattern_bytes(kBlk, static_cast<uint8_t>(0x80 + i));
      std::memcpy(bufs.back().data(), pat.data(), kBlk);
      wreqs[i].op = storage::StorageIoRequest::Op::kWrite;
      wreqs[i].offset = (i + 1) * kBlk;
      wreqs[i].buf = bufs.back().data();
      wreqs[i].length = kBlk;
    }
    ASSERT_EQ(eng.submit_batch(wreqs.data(), kBatch), static_cast<int>(kBatch));
    for (size_t i = 0; i < kBatch; ++i) {
      EXPECT_EQ(wreqs[i].result, static_cast<ssize_t>(kBlk));
    }

    // Unaligned read-back via IStorageIoEngine automatic 4K bounce
    std::string slice(1234, '\0');
    ASSERT_EQ(eng.pread(0, kBlk + 555, slice.data(), slice.size()),
              static_cast<ssize_t>(slice.size()));
    std::string exp0 = make_pattern_bytes(kBlk, 0x80);
    EXPECT_EQ(slice, exp0.substr(555, 1234));

    EXPECT_EQ(eng.fdatasync(0), 0);
    EXPECT_EQ(eng.discard(0, kBlk, kBlk), 0);
    EXPECT_EQ(mock.flushes.load(), 1u);
    EXPECT_EQ(mock.unmaps.load(), 1u);
    EXPECT_GT(mock.dma_allocs.load(), 0u);

    bufs.clear();
    eng.close();
  }
  // Pool destructor releases all cached DMA buffers cleanly (zero ASan/LSan leak!)
  EXPECT_EQ(mock.dma_allocs.load(), mock.dma_frees.load());
  g_mock_spdk = nullptr;
}

// 5. Decorators: MetricIoEngineDecorator + QosIoEngineDecorator + SlidingBypassIoDecorator
TEST(StorageIoEngineTest, DecoratorsMetricsQosPriorityAndSlidingBypass) {
  auto mem = std::make_shared<storage::MemoryBlockIoEngine>(
      4ULL * 1024 * 1024, 4096, /*require_aligned=*/true);
  ASSERT_EQ(mem->init(), 0);

  auto bypass = std::make_shared<storage::SlidingBypassIoDecorator>(mem, 50);
  storage::QosIoEngineDecorator::Options qopts;
  qopts.fg_read_mbps = 0;     // Foreground reads unlimited
  qopts.bg_write_mbps = 20;   // Background writes capped at 20 MiB/s
  auto qos = std::make_shared<storage::QosIoEngineDecorator>(bypass, qopts);
  auto metrics = std::make_shared<storage::MetricIoEngineDecorator>(qos);

  // Write 3 × 1 MiB background blocks (exceeds 1 MiB initial burst -> triggers QoS throttle)
  std::string blk = make_pattern_bytes(1024 * 1024, 0x11);
  for (int i = 0; i < 3; ++i) {
    ASSERT_EQ(metrics->pwrite(0, static_cast<uint64_t>(i) * 1024 * 1024,
                              blk.data(), blk.size(),
                              storage::IoPriority::kAsyncWriteback),
              static_cast<ssize_t>(blk.size()));
  }
  EXPECT_GT(qos->throttled_ops(), 0u);
  EXPECT_GT(qos->throttled_us(), 0u);
  EXPECT_EQ(metrics->priority_ops(storage::IoPriority::kAsyncWriteback), 3u);

  // Foreground reads remain unthrottled (0 additional throttle ops)
  const uint64_t throttled_before = qos->throttled_ops();
  std::string out(65536, '\0');
  ASSERT_EQ(metrics->pread(0, 0, out.data(), out.size(),
                           storage::IoPriority::kForegroundRead),
            static_cast<ssize_t>(out.size()));
  EXPECT_EQ(qos->throttled_ops(), throttled_before);
  EXPECT_EQ(metrics->priority_ops(storage::IoPriority::kForegroundRead), 1u);

  // Fault injection trips SlidingBypassIoDecorator cleanly
  mem->set_inject_error(-EIO);
  for (int i = 0; i < 12; ++i) {
    (void)metrics->pread(0, 0, out.data(), 4096,
                         storage::IoPriority::kForegroundRead);
  }
  EXPECT_GT(bypass->bypass_trips(), 0u);
  EXPECT_GT(metrics->total_errors(), 0u);

  std::string prom;
  metrics->append_prometheus_metrics(prom, "test_ossfs");
  EXPECT_NE(prom.find("test_ossfs_io_decorator_total_ops"), std::string::npos);
  EXPECT_NE(prom.find("test_ossfs_io_qos_throttled_ops_total"),
            std::string::npos);
  EXPECT_NE(prom.find("test_ossfs_io_sliding_bypass_trips_total"),
            std::string::npos);
}

// 6. WindowedTinyLfuPolicy: warmup bypass, 1-hit scan rejection, hot admission, halving decay
TEST(StorageIoEngineTest, WindowedTinyLfuAdmissionAndDecay) {
  engine::WindowedTinyLfuPolicy::Options opts;
  opts.width = 4096;
  opts.min_frequency = 2;
  opts.reset_window = 500;
  opts.warmup_bypass_ratio = 0.50;
  engine::WindowedTinyLfuPolicy pol(opts);

  // Below warmup threshold (< 50% fill): admits even 1-hit keys while training sketch
  EXPECT_TRUE(pol.should_admit(0x1001ULL, 0.25));
  EXPECT_EQ(pol.rejected(), 0u);

  // At/above 50% fill: 1-hit cold scan keys must be rejected, repeated hot keys admitted!
  size_t cold_rejected = 0;
  for (uint64_t k = 10000; k < 10100; ++k) {
    if (!pol.should_admit(k * 0x9E3779B97F4A7C15ULL, 0.80)) {
      ++cold_rejected;
    }
  }
  EXPECT_GE(cold_rejected, 95u);

  // Hot key accessed twice -> second call must be admitted!
  const uint64_t hot_key = 0xDEADBEEFCAFEBABEULL;
  pol.record_access(hot_key);
  EXPECT_TRUE(pol.should_admit(hot_key, 0.85));

  // Trigger halving decay across reset_window samples
  for (uint64_t i = 0; i < 600; ++i) {
    pol.record_access(0xABCDEF0000ULL + i);
  }
  EXPECT_GE(pol.decays(), 1u);
}

// 7. ChunkBlockCacheEngine: dual-SuperBlock crash recovery (corrupt SB A -> recover SB B)
//    + CRC32C silent bit-flip auto-evict + online run_scrub()
TEST(StorageIoEngineTest, ChunkBlockDualSuperBlockRecoveryAndCrcScrub) {
  constexpr uint64_t kBs = 65536;
  auto mem = std::make_shared<storage::MemoryBlockIoEngine>(
      4ULL * 1024 * 1024, 4096, true);
  ASSERT_EQ(mem->init(), 0);

  engine::ChunkBlockCacheEngine::Options opts;
  opts.block_size = kBs;
  opts.max_bytes = 2ULL * 1024 * 1024;
  opts.verify_crc32c = true;
  opts.enable_bg_reclaim = false;

  std::vector<std::string> payloads;
  for (int i = 0; i < 6; ++i) {
    payloads.push_back(make_pattern_bytes(kBs, static_cast<uint8_t>(0x20 + i)));
  }

  uint64_t saved_slot0_off = 0;
  uint64_t saved_slot1_off = 0;
  {
    engine::ChunkBlockCacheEngine eng(mem, opts);
    ASSERT_EQ(eng.init(), 0);
    ASSERT_GT(eng.slot_count(), 10u);

    std::vector<engine::BlockWriteItem> batch;
    for (int i = 0; i < 6; ++i) {
      batch.push_back({make_key("/dataset/f.bin", "etag_v1", 6 * kBs, kBs, i),
                       payloads[i].data(), payloads[i].size(), nullptr});
    }
    ASSERT_EQ(eng.put_blocks_batch(batch), 0);
    EXPECT_EQ(eng.engine_stats().item_count, 6u);

    uint32_t s0 = 0, s1 = 0;
    ASSERT_TRUE(
        eng.lookup_slot_id(make_key("/dataset/f.bin", "etag_v1", 6 * kBs, kBs, 0),
                           &s0));
    ASSERT_TRUE(
        eng.lookup_slot_id(make_key("/dataset/f.bin", "etag_v1", 6 * kBs, kBs, 1),
                           &s1));
    saved_slot0_off = eng.slot_data_offset(s0);
    saved_slot1_off = eng.slot_data_offset(s1);
    eng.shutdown();
  }

  // Simulate torn/corrupted SuperBlock A at offset 0 — SuperBlock B at offset 4096 intact!
  mem->corrupt_byte(0);
  mem->corrupt_byte(16);

  // Reopen engine on the exact same backing block device -> MUST recover all 6 blocks!
  {
    engine::ChunkBlockCacheEngine eng(mem, opts);
    ASSERT_EQ(eng.init(), 0);
    EXPECT_EQ(eng.engine_stats().item_count, 6u);

    for (int i = 0; i < 6; ++i) {
      std::string got(kBs, '\0');
      TierReadContext ctx;
      ssize_t n = eng.read_block(
          make_key("/dataset/f.bin", "etag_v1", 6 * kBs, kBs, i), 0, got.data(),
          got.size(), &ctx);
      ASSERT_EQ(n, static_cast<ssize_t>(kBs));
      EXPECT_EQ(got, payloads[i]);
    }

    // Corrupt a data byte inside block 0 -> foreground read detects CRC mismatch,
    // returns -ENOENT, and auto-evicts the corrupted slot!
    mem->corrupt_byte(saved_slot0_off + 123);
    std::string got0(kBs, '\0');
    EXPECT_EQ(eng.read_block(
                  make_key("/dataset/f.bin", "etag_v1", 6 * kBs, kBs, 0), 0,
                  got0.data(), got0.size(), nullptr),
              -ENOENT);
    EXPECT_EQ(eng.engine_stats().crc_errors, 1u);
    EXPECT_FALSE(eng.contains_block(
        make_key("/dataset/f.bin", "etag_v1", 6 * kBs, kBs, 0)));

    // Corrupt a data byte inside block 1 -> background run_scrub() catches & evicts it!
    mem->corrupt_byte(saved_slot1_off + 512);
    size_t corrupt_found = eng.run_scrub(64);
    EXPECT_EQ(corrupt_found, 1u);
    EXPECT_GE(eng.engine_stats().scrub_checked, 5u);
    EXPECT_EQ(eng.engine_stats().scrub_corrupt, 1u);
    EXPECT_FALSE(eng.contains_block(
        make_key("/dataset/f.bin", "etag_v1", 6 * kBs, kBs, 1)));

    eng.shutdown();
  }
}

// 8. ChunkBlockCacheEngine: L0/L1/L2 watermarks + background reclaim + discard + invalidate
TEST(StorageIoEngineTest, ChunkBlockWatermarksReclaimDiscardAndInvalidate) {
  constexpr uint64_t kBs = 65536;
  // ~10 slots capacity (10 × 64 KiB + meta/superblock)
  auto mem = std::make_shared<storage::MemoryBlockIoEngine>(
      1024ULL * 1024, 4096, true);
  ASSERT_EQ(mem->init(), 0);

  engine::ChunkBlockCacheEngine::Options opts;
  opts.block_size = kBs;
  opts.max_bytes = 10ULL * kBs;
  opts.enable_discard = true;
  opts.watermark_l1_pct = 60;
  opts.watermark_l2_pct = 85;
  opts.enable_bg_reclaim = false;  // drive explicitly for determinism

  engine::ChunkBlockCacheEngine eng(mem, opts);
  ASSERT_EQ(eng.init(), 0);
  const uint64_t nslots = eng.slot_count();
  ASSERT_GE(nslots, 8u);

  // Fill past L1 and L2 -> triggers synchronous L2 emergency eviction + discard!
  const std::string blk = make_pattern_bytes(kBs, 0x42);
  for (uint64_t i = 0; i < nslots + 4; ++i) {
    ASSERT_EQ(eng.put_block(make_key("/stream/f" + std::to_string(i), "v1",
                                     kBs, kBs, 0),
                            blk.data(), blk.size()),
              0);
  }
  const auto st = eng.engine_stats();
  EXPECT_GT(st.evictions, 0u);
  EXPECT_GT(st.discards, 0u);
  EXPECT_GT(mem->discard_calls(), 0u);

  // Explicit reclaim_bytes drops usage cleanly
  const uint64_t used_before = eng.engine_stats().used_bytes;
  size_t freed = eng.reclaim_bytes(2 * kBs);
  EXPECT_GE(freed, 2u);
  EXPECT_LT(eng.engine_stats().used_bytes, used_before);

  // Version-agnostic invalidate_file erases all blocks of a file cleanly
  for (uint64_t b = 0; b < 3; ++b) {
    ASSERT_EQ(eng.put_block(make_key("/victim.bin", "etag_x", 3 * kBs, kBs, b),
                            blk.data(), blk.size()),
              0);
  }
  EXPECT_TRUE(
      eng.contains_block(make_key("/victim.bin", "etag_x", 3 * kBs, kBs, 0)));
  eng.invalidate_file("test_scope", "/victim.bin");
  EXPECT_FALSE(
      eng.contains_block(make_key("/victim.bin", "etag_x", 3 * kBs, kBs, 0)));
  EXPECT_FALSE(
      eng.contains_block(make_key("/victim.bin", "etag_x", 3 * kBs, kBs, 2)));

  // P49 invariant: sse_c_no_disk_persist skips persisting plaintext!
  TierReadContext ssec_ctx;
  ssec_ctx.sse_c_no_disk_persist = true;
  EXPECT_EQ(eng.put_block(make_key("/secret.bin", "v1", kBs, kBs, 0),
                          blk.data(), blk.size(), &ssec_ctx),
            0);
  EXPECT_FALSE(
      eng.contains_block(make_key("/secret.bin", "v1", kBs, kBs, 0)));

  eng.shutdown();
}

// 9. LocalFsTier batched async SSD write-behind over ChunkBlock + LibAio & IoUring
TEST(StorageIoEngineTest, LocalFsTierBatchedAsyncWritebackOverLibAioAndIoUring) {
  const std::string dir = make_temp_dir("lfs_wb");
  std::vector<storage::StorageIoEngineKind> backends = {
      storage::StorageIoEngineKind::kPosixDirect,
      storage::StorageIoEngineKind::kLibAio,
  };
  if (storage::IoUringIoEngine::probe_supported()) {
    backends.push_back(storage::StorageIoEngineKind::kIoUring);
  }

  constexpr uint64_t kBs = 65536;
  for (auto io_kind : backends) {
    LocalFsTier::Options opts;
    opts.block_size = kBs;
    opts.enable_mem = true;
    opts.mem_opts.backend = ShmFileCache::BackendKind::kDramAnon;
    opts.mem_opts.max_bytes = 4ULL * 1024 * 1024;
    opts.mem_opts.segment_bytes = 4ULL * 1024 * 1024;
    opts.mem_opts.slab_bytes = 256ULL * 1024;
    opts.mem_opts.block_size = kBs;
    opts.mem_opts.num_shards = 2;

    opts.enable_ssd = true;
    opts.async_ssd_writeback = true;
    opts.ssd_opts.dir =
        dir + "/ssd_" + std::to_string(static_cast<int>(io_kind));
    opts.ssd_opts.max_bytes = 4ULL * 1024 * 1024;
    opts.ssd_opts.block_size = kBs;
    opts.ssd_opts.cache_engine = engine::DiskCacheEngineKind::kChunkBlock;
    opts.ssd_opts.io_engine = io_kind;
    opts.ssd_opts.io_depth = 32;
    opts.ssd_opts.io_queues = 2;

    LocalFsTier lfs(opts);
    ASSERT_EQ(lfs.init(), 0);
    ASSERT_TRUE(lfs.mem_enabled());
    ASSERT_TRUE(lfs.ssd_enabled());

    for (uint64_t i = 0; i < 12; ++i) {
      std::string pat = make_pattern_bytes(kBs, static_cast<uint8_t>(i + 3));
      ASSERT_EQ(lfs.put_block(make_key("/batch.bin", "v1", 12 * kBs, kBs, i),
                              pat.data(), pat.size()),
                0);
    }
    lfs.flush_async_ssd();
    EXPECT_EQ(lfs.ssd_async_writes_completed(), 12u);

    // Bypass L1 SHM to verify all 12 blocks landed intact in L2 ChunkBlock SSD!
    for (uint64_t i = 0; i < 12; ++i) {
      std::string got(kBs, '\0');
      TierReadContext rctx;
      rctx.bypass_local_mem = true;
      ASSERT_EQ(lfs.read_block(make_key("/batch.bin", "v1", 12 * kBs, kBs, i),
                               0, got.data(), got.size(), &rctx),
                static_cast<ssize_t>(kBs));
      EXPECT_EQ(rctx.hit_tier, CacheTierKind::kLocalSsdFile);
      EXPECT_EQ(got, make_pattern_bytes(kBs, static_cast<uint8_t>(i + 3)));
    }
  }
  cleanup_dir(dir);
}

// 10. ChainBuilder E2E + kAuto probe + UDS ssd-status/ssd-scrub + Prometheus export
TEST(StorageIoEngineTest, ChainBuilderDeclarativeChunkBlockAndObservability) {
  const std::string dir = make_temp_dir("chain_cb");
  constexpr uint64_t kBs = 65536;
  const std::string remote_data = make_pattern_bytes(4 * kBs, 0x77);
  std::atomic<uint64_t> remote_calls{0};

  auto remote = std::make_shared<CallbackRemoteOriginTier>(
      [&](const TierCacheKey & /*k*/, uint64_t off, void *dst, size_t len,
          std::string *ver_out) -> ssize_t {
        remote_calls.fetch_add(1);
        if (off >= remote_data.size()) return 0;
        size_t n = std::min<size_t>(len, remote_data.size() - off);
        std::memcpy(dst, remote_data.data() + off, n);
        if (ver_out) *ver_out = "v_remote";
        return static_cast<ssize_t>(n);
      },
      nullptr, "mock_s3");

  ChainBuildOptions copts;
  copts.chain_spec = "local(ssd)->remote";
  copts.block_size = kBs;
  copts.enable_local_mem = false;
  copts.enable_local_ssd = true;
  copts.ssd_opts.dir = dir + "/ssd";
  copts.ssd_opts.max_bytes = 4ULL * 1024 * 1024;
  copts.ssd_opts.block_size = kBs;
  copts.ssd_opts.cache_engine = engine::DiskCacheEngineKind::kChunkBlock;
  copts.ssd_opts.io_engine = storage::StorageIoEngineKind::kAuto;
  copts.ssd_opts.admission_policy = engine::AdmissionPolicyKind::kTinyLfu;
  copts.ssd_opts.enable_discard = true;
  copts.remote_tier = remote;

  BuiltChain built;
  std::string err;
  ASSERT_EQ(build_tiered_cache_chain(copts, &built, &err), 0) << err;
  ASSERT_NE(built.pipeline, nullptr);
  ASSERT_NE(built.ssd_tier, nullptr);
  EXPECT_EQ(built.chain_description, "local(ssd)->remote(mock_s3)");

  // Cold read fetches from Remote and warms ChunkBlock L2 SSD
  std::string got(4 * kBs, '\0');
  TierReadContext ctx1;
  ASSERT_EQ(built.pipeline->read_range("test_scope", "/model.bin", "v_remote",
                                       remote_data.size(), 0, got.data(),
                                       got.size(), &ctx1),
            static_cast<ssize_t>(remote_data.size()));
  EXPECT_EQ(got, remote_data);
  EXPECT_EQ(ctx1.hit_tier, CacheTierKind::kRemoteOrigin);
  const uint64_t calls_after_cold = remote_calls.load();
  EXPECT_GT(calls_after_cold, 0u);

  // Warm read hits ChunkBlock L2 SSD directly (0 new Remote GETs!)
  std::string got2(4 * kBs, '\0');
  TierReadContext ctx2;
  ASSERT_EQ(built.pipeline->read_range("test_scope", "/model.bin", "v_remote",
                                       remote_data.size(), 0, got2.data(),
                                       got2.size(), &ctx2),
            static_cast<ssize_t>(remote_data.size()));
  EXPECT_EQ(got2, remote_data);
  EXPECT_EQ(ctx2.hit_tier, CacheTierKind::kLocalSsdFile);
  EXPECT_EQ(remote_calls.load(), calls_after_cold);

  // Verify UDS admin commands (tiered-cache, ssd-status, ssd-scrub) & Prometheus
  const std::string tc_json =
      built.pipeline->handle_admin_command("tiered-cache", "");
  EXPECT_NE(tc_json.find("\"ssd_engine\""), std::string::npos);
  EXPECT_NE(tc_json.find("\"engine\":\"chunk_block\""), std::string::npos);

  const std::string ssd_status =
      built.pipeline->handle_admin_command("ssd-status", "");
  EXPECT_NE(ssd_status.find("\"admission\":\"tinylfu\""), std::string::npos);

  const std::string scrub_res =
      built.pipeline->handle_admin_command("ssd-scrub", "16");
  EXPECT_NE(scrub_res.find("\"ok\":true"), std::string::npos);
  EXPECT_NE(scrub_res.find("\"corrupt_evicted\":0"), std::string::npos);

  std::string prom;
  built.pipeline->append_prometheus_metrics(prom, "ossfs2_tiered_cache");
  EXPECT_NE(prom.find("ossfs2_tiered_cache_ssd_engine_used_bytes"),
            std::string::npos);
  EXPECT_NE(prom.find("ossfs2_tiered_cache_io_decorator_total_ops"),
            std::string::npos);

  cleanup_dir(dir);
}

// 11. SparseFileCacheEngine: retains zero-copy FD handoff + TinyLFU + CRC32C
TEST(StorageIoEngineTest, SparseFileCacheEngineRetainsFdHandoffAndCrc) {
  const std::string dir = make_temp_dir("sparse_eng");
  constexpr uint64_t kBs = 65536;

  LocalSsdTier::Options opts;
  opts.dir = dir + "/sparse";
  opts.max_bytes = 4ULL * 1024 * 1024;
  opts.block_size = kBs;
  opts.cache_engine = engine::DiskCacheEngineKind::kSparseFile;
  opts.io_engine = storage::StorageIoEngineKind::kPosixBuffered;
  opts.verify_crc32c = true;

  LocalSsdTier ssd(opts);
  ASSERT_EQ(ssd.init(), 0);
  ASSERT_NE(ssd.underlying(), nullptr);
  ASSERT_TRUE(ssd.cache_engine()->supports_fd_handoff());

  const std::string blk = make_pattern_bytes(kBs, 0x99);
  const TierCacheKey k = make_key("/sparse_f.bin", "v1", kBs, kBs, 0);
  ASSERT_EQ(ssd.put_block(k, blk.data(), blk.size()), 0);

  // Zero-copy FD handoff still works 100% on SparseFileCacheEngine!
  int fd = -1;
  off_t off = 0;
  ssize_t n = ssd.open_cached_range_fd(k, 0, kBs, &fd, &off);
  ASSERT_EQ(n, static_cast<ssize_t>(kBs));
  ASSERT_GE(fd, 0);
  std::string fd_got(kBs, '\0');
  ASSERT_EQ(::pread(fd, fd_got.data(), kBs, off), static_cast<ssize_t>(kBs));
  ::close(fd);
  EXPECT_EQ(fd_got, blk);

  uint32_t crc = 0, clen = 0;
  ASSERT_TRUE(ssd.lookup_cached_block_crc(k, &crc, &clen));
  EXPECT_EQ(clen, kBs);
  EXPECT_EQ(crc, tiered_crc32c(blk.data(), blk.size()));

  cleanup_dir(dir);
}

// 12. Hardware-accelerated Castagnoli CRC32C bit-exactness vs software table
TEST(StorageIoEngineTest, HardwareCrc32cMatchesStandardVectorAndSoftware) {
  static constexpr char kVec[] = "123456789";
  EXPECT_EQ(tiered_crc32c(kVec, 9), 0xE3069283u);
  EXPECT_EQ(tiered_crc32c_sw(kVec, 9), 0xE3069283u);

  const std::string buf = make_pattern_bytes(131072 + 13, 0xA5);
  for (size_t off : {size_t{0}, size_t{1}, size_t{3}, size_t{7}, size_t{15}}) {
    const size_t len = buf.size() - off;
    EXPECT_EQ(tiered_crc32c(buf.data() + off, len, 0x12345678u),
              tiered_crc32c_sw(buf.data() + off, len, 0x12345678u));
  }
}

// 13. StripedChunkBlockEngine: CSV multi-disk striping + parallel batch R/W + Prometheus
TEST(StorageIoEngineTest, StripedChunkBlockMultiDiskCsvAndBatchFanout) {
  const std::string dir = make_temp_dir("striped_csv");
  constexpr uint64_t kBs = 65536;

  LocalSsdTier::Options opts;
  opts.cache_engine = engine::DiskCacheEngineKind::kChunkBlock;
  opts.io_engine = storage::IoUringIoEngine::probe_supported()
                       ? storage::StorageIoEngineKind::kIoUring
                       : storage::StorageIoEngineKind::kPosixDirect;
  opts.device_path =
      dir + "/nvme0.dat," + dir + "/nvme1.dat," + dir + "/nvme2.dat";
  opts.max_bytes = 12ULL * 1024 * 1024;  // 4 MiB per shard
  opts.block_size = kBs;
  opts.io_queues = 2;

  LocalSsdTier ssd(opts);
  ASSERT_EQ(ssd.init(), 0);
  auto striped = std::dynamic_pointer_cast<engine::StripedChunkBlockEngine>(
      ssd.cache_engine());
  ASSERT_NE(striped, nullptr);
  EXPECT_EQ(striped->shard_count(), 3u);
  EXPECT_EQ(striped->healthy_shard_count(), 3u);

  constexpr size_t kN = 24;
  std::vector<std::string> pats;
  std::vector<engine::BlockWriteItem> witems;
  for (size_t i = 0; i < kN; ++i) {
    pats.push_back(make_pattern_bytes(kBs, static_cast<uint8_t>(i + 1)));
    witems.push_back({make_key("/weights.safetensors", "v1", kN * kBs, kBs, i),
                      pats.back().data(), pats.back().size(), nullptr});
  }
  ASSERT_EQ(ssd.put_blocks_batch(witems), 0);

  // Every shard should have received a non-zero share of the 24 blocks!
  for (size_t s = 0; s < 3; ++s) {
    EXPECT_GT(striped->shard_engine(s)->engine_stats().item_count, 0u);
  }
  EXPECT_EQ(striped->engine_stats().item_count, kN);

  // Parallel multi-shard read_blocks_batch verification
  std::vector<std::string> rbufs(kN, std::string(kBs, '\0'));
  std::vector<engine::BlockReadItem> ritems(kN);
  for (size_t i = 0; i < kN; ++i) {
    ritems[i].key = make_key("/weights.safetensors", "v1", kN * kBs, kBs, i);
    ritems[i].dst = rbufs[i].data();
    ritems[i].len = kBs;
  }
  EXPECT_EQ(ssd.read_blocks_batch(ritems), kN);
  for (size_t i = 0; i < kN; ++i) {
    ASSERT_EQ(ritems[i].result, static_cast<ssize_t>(kBs));
    EXPECT_EQ(rbufs[i], pats[i]);
  }

  // Telemetry JSON & Prometheus per-shard counters
  const std::string sj = ssd.engine_stats_json();
  EXPECT_NE(sj.find("\"engine\":\"striped_chunk_block\""), std::string::npos);
  EXPECT_NE(sj.find("\"shard_count\":3"), std::string::npos);
  std::string prom;
  ssd.append_prometheus_metrics(prom, "ossfs2_test");
  EXPECT_NE(prom.find("ossfs2_test_ssd_engine_shards_healthy 3"),
            std::string::npos);

  // Cross-shard invalidate_file clears all 24 blocks cleanly
  ssd.invalidate_file("test_scope", "/weights.safetensors");
  EXPECT_EQ(striped->engine_stats().item_count, 0u);
  cleanup_dir(dir);
}

// 14. StripedChunkBlockEngine: single-shard fault isolation while healthy shards keep serving
TEST(StorageIoEngineTest, StripedChunkBlockFaultIsolationAndFailOpen) {
  constexpr uint64_t kBs = 65536;
  auto mem0 = std::make_shared<storage::MemoryBlockIoEngine>(
      2ULL * 1024 * 1024, 4096, true);
  auto mem1 = std::make_shared<storage::MemoryBlockIoEngine>(
      2ULL * 1024 * 1024, 4096, true);
  ASSERT_EQ(mem0->init(), 0);
  ASSERT_EQ(mem1->init(), 0);

  engine::ChunkBlockCacheEngine::Options copts;
  copts.block_size = kBs;
  copts.max_bytes = 2ULL * 1024 * 1024;
  copts.enable_bg_reclaim = false;

  auto e0 = std::make_shared<engine::ChunkBlockCacheEngine>(mem0, copts);
  auto e1 = std::make_shared<engine::ChunkBlockCacheEngine>(mem1, copts);

  engine::StripedChunkBlockEngine::Options sopts;
  sopts.error_isolate_threshold = 3;
  sopts.isolate_cooldown_sec = 30;
  engine::StripedChunkBlockEngine striped({{"disk0", e0}, {"disk1", e1}},
                                          sopts);
  ASSERT_EQ(striped.init(), 0);

  // Find one key mapping to shard 0 and one mapping to shard 1
  TierCacheKey k0, k1;
  bool found0 = false, found1 = false;
  for (uint64_t b = 0; b < 64 && (!found0 || !found1); ++b) {
    TierCacheKey cand = make_key("/iso.bin", "v1", 64 * kBs, kBs, b);
    size_t si = striped.shard_index_for(cand);
    if (si == 0 && !found0) {
      k0 = cand;
      found0 = true;
    } else if (si == 1 && !found1) {
      k1 = cand;
      found1 = true;
    }
  }
  ASSERT_TRUE(found0 && found1);

  const std::string p0 = make_pattern_bytes(kBs, 0x10);
  const std::string p1 = make_pattern_bytes(kBs, 0x20);
  ASSERT_EQ(striped.put_block(k0, p0.data(), p0.size()), 0);
  ASSERT_EQ(striped.put_block(k1, p1.data(), p1.size()), 0);

  // Inject persistent -EIO on disk1 -> triggers automatic shard 1 isolation!
  mem1->set_inject_error(-EIO);
  std::string out(kBs, '\0');
  for (int i = 0; i < 4; ++i) {
    EXPECT_EQ(striped.read_block(k1, 0, out.data(), out.size(), nullptr),
              -ENOENT);
  }
  EXPECT_TRUE(striped.is_shard_isolated(1));
  EXPECT_FALSE(striped.is_shard_isolated(0));
  EXPECT_EQ(striped.healthy_shard_count(), 1u);

  // Healthy shard 0 continues serving 100% hits with zero interruption!
  std::string got0(kBs, '\0');
  ASSERT_EQ(striped.read_block(k0, 0, got0.data(), got0.size(), nullptr),
            static_cast<ssize_t>(kBs));
  EXPECT_EQ(got0, p0);
  striped.shutdown();
}

// 15. ChunkBlockCacheEngine::read_blocks_batch + TieredCachePipeline local batch read
TEST(StorageIoEngineTest, ChunkBlockBatchReadAndPipelineLocalBatch) {
  constexpr uint64_t kBs = 65536;
  auto mem = std::make_shared<storage::MemoryBlockIoEngine>(
      4ULL * 1024 * 1024, 4096, true);
  ASSERT_EQ(mem->init(), 0);

  engine::ChunkBlockCacheEngine::Options copts;
  copts.block_size = kBs;
  copts.max_bytes = 4ULL * 1024 * 1024;
  copts.verify_crc32c = true;
  copts.enable_bg_reclaim = false;

  auto cb = std::make_shared<engine::ChunkBlockCacheEngine>(mem, copts);
  ASSERT_EQ(cb->init(), 0);

  std::string full_file;
  for (int i = 0; i < 6; ++i) {
    std::string b = make_pattern_bytes(kBs, static_cast<uint8_t>(0x30 + i));
    full_file.append(b);
    ASSERT_EQ(cb->put_block(make_key("/batch_r.bin", "v1", 6 * kBs, kBs, i),
                            b.data(), b.size()),
              0);
  }

  auto ssd = std::make_shared<LocalSsdTier>(cb);
  TieredCachePipeline::Options popts;
  popts.block_size = kBs;
  auto pipe = std::make_shared<TieredCachePipeline>(popts);
  pipe->add_tier(ssd);

  const uint64_t submits_before = mem->batch_submits();
  std::string got(6 * kBs, '\0');
  TierReadContext ctx;
  ASSERT_EQ(pipe->read_range("test_scope", "/batch_r.bin", "v1", 6 * kBs, 0,
                             got.data(), got.size(), &ctx),
            static_cast<ssize_t>(6 * kBs));
  EXPECT_EQ(got, full_file);
  EXPECT_EQ(ctx.hit_tier, CacheTierKind::kLocalSsdFile);
  EXPECT_EQ(cb->engine_stats().batch_reads, 1u);
  // All 6 blocks read in ONE submit_batch() call!
  EXPECT_EQ(mem->batch_submits() - submits_before, 1u);

  // Inject bit-flip into slot for block 2 -> read_blocks_batch evicts ONLY block 2!
  uint32_t s2 = 0;
  ASSERT_TRUE(
      cb->lookup_slot_id(make_key("/batch_r.bin", "v1", 6 * kBs, kBs, 2), &s2));
  mem->corrupt_byte(cb->slot_data_offset(s2) + 77);

  std::vector<std::string> bufs(4, std::string(kBs, '\0'));
  std::vector<engine::BlockReadItem> ritems(4);
  for (int i = 0; i < 4; ++i) {
    ritems[i].key = make_key("/batch_r.bin", "v1", 6 * kBs, kBs, i);
    ritems[i].dst = bufs[i].data();
    ritems[i].len = kBs;
  }
  EXPECT_EQ(cb->read_blocks_batch(ritems), 3u);
  EXPECT_EQ(ritems[0].result, static_cast<ssize_t>(kBs));
  EXPECT_EQ(ritems[1].result, static_cast<ssize_t>(kBs));
  EXPECT_EQ(ritems[2].result, -ENOENT);
  EXPECT_EQ(ritems[3].result, static_cast<ssize_t>(kBs));
  EXPECT_FALSE(
      cb->contains_block(make_key("/batch_r.bin", "v1", 6 * kBs, kBs, 2)));
  cb->shutdown();
}

// 16. Shared-mutex concurrent read/write/evict stress + debounced async_meta_flush recovery
TEST(StorageIoEngineTest, ChunkBlockSharedLockStressAndAsyncMetaFlushRecovery) {
  const std::string dir = make_temp_dir("async_meta");
  constexpr uint64_t kBs = 65536;

  LocalSsdTier::Options opts;
  opts.cache_engine = engine::DiskCacheEngineKind::kChunkBlock;
  opts.io_engine = storage::StorageIoEngineKind::kPosixDirect;
  opts.device_path = dir + "/stress.dat";
  opts.max_bytes = 2ULL * 1024 * 1024;
  opts.block_size = kBs;

  std::vector<std::string> pats;
  for (int i = 0; i < 12; ++i) {
    pats.push_back(make_pattern_bytes(kBs, static_cast<uint8_t>(0x60 + i)));
  }

  {
    LocalSsdTier ssd(opts);
    ASSERT_EQ(ssd.init(), 0);
    for (int i = 0; i < 12; ++i) {
      ASSERT_EQ(ssd.put_block(make_key("/stress.bin", "v1", 12 * kBs, kBs, i),
                              pats[i].data(), pats[i].size()),
                0);
    }

    // 8 concurrent readers + 2 writers hammering shared_mutex & atomic pins
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> bad_reads{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
      threads.emplace_back([&, t]() {
        std::string buf(kBs, '\0');
        for (int iter = 0; iter < 60 && !stop.load(); ++iter) {
          int idx = (t + iter) % 12;
          ssize_t n = ssd.read_block(
              make_key("/stress.bin", "v1", 12 * kBs, kBs, idx), 0, buf.data(),
              buf.size(), nullptr);
          if (n == static_cast<ssize_t>(kBs) && buf != pats[idx]) {
            bad_reads.fetch_add(1);
          }
        }
      });
    }
    for (int w = 0; w < 2; ++w) {
      threads.emplace_back([&, w]() {
        for (int iter = 0; iter < 12; ++iter) {
          int idx = (w * 6 + iter) % 12;
          (void)ssd.put_block(make_key("/stress.bin", "v1", 12 * kBs, kBs, idx),
                              pats[idx].data(), pats[idx].size());
        }
      });
    }
    for (auto &th : threads) th.join();
    EXPECT_EQ(bad_reads.load(), 0u);
    ASSERT_EQ(ssd.flush_meta(), 0);
  }

  // Reopen after clean shutdown -> all 12 blocks recovered intact!
  {
    LocalSsdTier ssd2(opts);
    ASSERT_EQ(ssd2.init(), 0);
    EXPECT_EQ(ssd2.cache_engine()->engine_stats().item_count, 12u);
    for (int i = 0; i < 12; ++i) {
      std::string got(kBs, '\0');
      ASSERT_EQ(ssd2.read_block(make_key("/stress.bin", "v1", 12 * kBs, kBs, i),
                                0, got.data(), got.size(), nullptr),
                static_cast<ssize_t>(kBs));
      EXPECT_EQ(got, pats[i]);
    }
  }
  cleanup_dir(dir);
}

// 17. Offline ChunkBlockCacheEngine::inspect_offline_json() (clean, torn SB A, bit-rot)
TEST(StorageIoEngineTest, ChunkBlockOfflineInspectorCleanTornSbAndBitRot) {
  const std::string dir = make_temp_dir("cb_inspect");
  const std::string dev = dir + "/inspect.dat";
  constexpr uint64_t kBs = 65536;
  uint64_t slot0_off = 0;

  {
    LocalSsdTier::Options opts;
    opts.cache_engine = engine::DiskCacheEngineKind::kChunkBlock;
    opts.io_engine = storage::StorageIoEngineKind::kPosixBuffered;
    opts.device_path = dev;
    opts.max_bytes = 1024ULL * 1024;
    opts.block_size = kBs;
    LocalSsdTier ssd(opts);
    ASSERT_EQ(ssd.init(), 0);
    for (int i = 0; i < 4; ++i) {
      std::string pat = make_pattern_bytes(kBs, static_cast<uint8_t>(i + 1));
      ASSERT_EQ(ssd.put_block(make_key("/f.bin", "v1", 4 * kBs, kBs, i),
                              pat.data(), pat.size()),
                0);
    }
    auto cb = std::dynamic_pointer_cast<engine::ChunkBlockCacheEngine>(
        ssd.cache_engine());
    ASSERT_NE(cb, nullptr);
    uint32_t s0 = 0;
    ASSERT_TRUE(cb->lookup_slot_id(make_key("/f.bin", "v1", 4 * kBs, kBs, 0),
                                   &s0));
    slot0_off = cb->slot_data_offset(s0);
  }

  // Case A: Clean image + full data CRC verification
  std::string json, err;
  EXPECT_EQ(engine::ChunkBlockCacheEngine::inspect_offline_json(
                dev, /*verify_data=*/true, &json, &err),
            0)
      << err;
  EXPECT_NE(json.find("\"ok\":true"), std::string::npos);
  EXPECT_NE(json.find("\"superblock_mirrored\":true"), std::string::npos);
  EXPECT_NE(json.find("\"occupied_slots\":4"), std::string::npos);
  EXPECT_NE(json.find("\"data_checked\":4"), std::string::npos);
  EXPECT_NE(json.find("\"data_corrupt\":0"), std::string::npos);

  // Case B: Corrupt SuperBlock A at offset 0 -> falls back cleanly to SuperBlock B!
  {
    int fd = ::open(dev.c_str(), O_RDWR);
    ASSERT_GE(fd, 0);
    uint8_t bad[8] = {0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88};
    ASSERT_EQ(::pwrite(fd, bad, sizeof(bad), 0), static_cast<ssize_t>(sizeof(bad)));
    ::close(fd);
  }
  json.clear();
  EXPECT_EQ(engine::ChunkBlockCacheEngine::inspect_offline_json(
                dev, /*verify_data=*/false, &json, &err),
            0);
  EXPECT_NE(json.find("\"active_superblock\":\"B\""), std::string::npos);
  EXPECT_NE(json.find("\"superblock_a\":{\"valid\":false"), std::string::npos);
  EXPECT_NE(json.find("\"superblock_b\":{\"valid\":true"), std::string::npos);

  // Case C: Corrupt a data byte inside slot 0 -> --verify-data flags data_corrupt=1!
  {
    int fd = ::open(dev.c_str(), O_RDWR);
    ASSERT_GE(fd, 0);
    uint8_t b = 0;
    ASSERT_EQ(::pread(fd, &b, 1, static_cast<off_t>(slot0_off + 33)), 1);
    b ^= 0xFFu;
    ASSERT_EQ(::pwrite(fd, &b, 1, static_cast<off_t>(slot0_off + 33)), 1);
    ::close(fd);
  }
  json.clear();
  EXPECT_NE(engine::ChunkBlockCacheEngine::inspect_offline_json(
                dev, /*verify_data=*/true, &json, &err),
            0);
  EXPECT_NE(json.find("\"ok\":false"), std::string::npos);
  EXPECT_NE(json.find("\"data_corrupt\":1"), std::string::npos);

  cleanup_dir(dir);
}

// 18. IoUringIoEngine: IOPOLL probe graceful fallback + fdatasync on regular file
TEST(StorageIoEngineTest, IoUringIopollGracefulFallbackAndFdatasync) {
  if (!storage::IoUringIoEngine::probe_supported()) {
    GTEST_SKIP() << "io_uring not available in current kernel/sandbox";
  }
  const std::string dir = make_temp_dir("uring_iopoll_fb");
  const std::string path = dir + "/iopoll_fb.dat";

  storage::StorageIoEngineOptions opts;
  opts.kind = storage::StorageIoEngineKind::kIoUring;
  opts.device_path = path;
  opts.capacity_bytes = 256 * 1024;
  opts.io_depth = 16;
  opts.num_queues = 2;
  opts.direct_io = true;
  opts.io_uring_iopoll = true;

  storage::IoUringIoEngine io(opts);
  ASSERT_EQ(io.init(), 0);

  storage::AlignedBufferGuard wbuf(io.buffer_pool(), 4096);
  ASSERT_TRUE(wbuf.valid());
  std::memset(wbuf.data(), 0x5A, 4096);
  ASSERT_EQ(io.pwrite(0, 0, wbuf.data(), 4096), 4096);
  ASSERT_EQ(io.fdatasync(0), 0);

  storage::AlignedBufferGuard rbuf(io.buffer_pool(), 4096);
  ASSERT_TRUE(rbuf.valid());
  ASSERT_EQ(io.pread(0, 0, rbuf.data(), 4096), 4096);
  EXPECT_EQ(std::memcmp(wbuf.data(), rbuf.data(), 4096), 0);

  const std::string st = io.stats_json();
  EXPECT_NE(st.find("\"errors\":0"), std::string::npos);
  io.close();
  cleanup_dir(dir);
}

// 19. P0-2: ChunkBlockCacheEngine sequential read-ahead & sub-block coalescing
TEST(StorageIoEngineTest, P0_ChunkBlock_SequentialReadAheadAndSubBlockCoalescing) {
  constexpr uint64_t kBs = 65536;
  constexpr size_t kNumBlks = 8;
  auto raw_mem = std::make_shared<storage::MemoryBlockIoEngine>(
      4ULL * 1024 * 1024, 4096, true);
  ASSERT_EQ(raw_mem->init(), 0);
  auto metric_io = std::make_shared<storage::MetricIoEngineDecorator>(raw_mem);

  engine::ChunkBlockCacheEngine::Options opts;
  opts.block_size = kBs;
  opts.max_bytes = 4ULL * 1024 * 1024;
  opts.verify_crc32c = true;
  opts.enable_bg_reclaim = false;
  opts.read_cache_blocks = 16;
  opts.seq_readahead_blocks = 4;

  engine::ChunkBlockCacheEngine eng(metric_io, opts);
  ASSERT_EQ(eng.init(), 0);

  std::vector<std::string> payloads;
  for (size_t i = 0; i < kNumBlks; ++i) {
    payloads.push_back(make_pattern_bytes(kBs, static_cast<uint8_t>(0x40 + i)));
    ASSERT_EQ(eng.put_block(make_key("/seq/stream.bin", "v1", kNumBlks * kBs,
                                     kBs, i),
                            payloads.back().data(), payloads.back().size()),
              0);
  }

  uint32_t s0 = 0;
  ASSERT_TRUE(eng.lookup_slot_id(
      make_key("/seq/stream.bin", "v1", kNumBlks * kBs, kBs, 0), &s0));
  const uint64_t slot0_off = eng.slot_data_offset(s0);

  // Read block 0 in 16 x 4 KiB sub-block reads -> ONLY 1 physical batch read
  // (bringing in blocks 0..3) and 15 zero-I/O read_cache hits!
  std::string rebuilt0(kBs, '\0');
  for (size_t off = 0; off < kBs; off += 4096) {
    ssize_t n = eng.read_block(
        make_key("/seq/stream.bin", "v1", kNumBlks * kBs, kBs, 0), off,
        rebuilt0.data() + off, 4096, nullptr);
    ASSERT_EQ(n, 4096);
  }
  EXPECT_EQ(rebuilt0, payloads[0]);
  EXPECT_GE(eng.read_cache_hits(), 15u);
  EXPECT_GE(eng.readahead_blocks(), 3u);

  // Read blocks 1..7 sequentially -> prefetched blocks hit read_cache_ cleanly!
  const uint64_t rc_before = eng.read_cache_hits();
  for (size_t i = 1; i < kNumBlks; ++i) {
    std::string got(kBs, '\0');
    ASSERT_EQ(eng.read_block(make_key("/seq/stream.bin", "v1", kNumBlks * kBs,
                                      kBs, i),
                             0, got.data(), got.size(), nullptr),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(got, payloads[i]);
  }
  EXPECT_GE(eng.read_cache_hits(), rc_before + 5u);

  // Because block 0's tail was consumed, on-disk bit-rot on block 0 is still
  // caught immediately by CRC32C on a subsequent fresh read!
  raw_mem->corrupt_byte(slot0_off + 77);
  std::string again0(kBs, '\0');
  EXPECT_EQ(eng.read_block(
                make_key("/seq/stream.bin", "v1", kNumBlks * kBs, kBs, 0), 0,
                again0.data(), again0.size(), nullptr),
            -ENOENT);
  EXPECT_EQ(eng.engine_stats().crc_errors, 1u);

  eng.shutdown();
}

// 20. P2-2: SpdkBdevIoEngine target spec parser & scatter-gather iov batch I/O
TEST(StorageIoEngineTest, P2_SpdkIoEngine_TargetSpecParserAndScatterGatherIov) {
  storage::SpdkTargetSpec spec;
  ASSERT_TRUE(storage::parse_spdk_target_spec("spdk:bdev:Nvme0n1", &spec));
  EXPECT_EQ(spec.mode, storage::SpdkTargetMode::kBdev);
  EXPECT_EQ(spec.target_name, "Nvme0n1");

  ASSERT_TRUE(storage::parse_spdk_target_spec("spdk:Malloc0", &spec));
  EXPECT_EQ(spec.mode, storage::SpdkTargetMode::kBdev);
  EXPECT_EQ(spec.target_name, "Malloc0");

  ASSERT_TRUE(storage::parse_spdk_target_spec(
      "spdk:json:/etc/spdk/bdev.json:Nvme0n1", &spec));
  EXPECT_EQ(spec.mode, storage::SpdkTargetMode::kBdevJson);
  EXPECT_EQ(spec.json_config_path, "/etc/spdk/bdev.json");
  EXPECT_EQ(spec.target_name, "Nvme0n1");

  ASSERT_TRUE(storage::parse_spdk_target_spec(
      "spdk:trtype:PCIe traddr:0000:81:00.0", &spec));
  EXPECT_EQ(spec.mode, storage::SpdkTargetMode::kNvmePcie);
  EXPECT_EQ(spec.target_name, "0000:81:00.0");
  EXPECT_EQ(spec.transport_id, "trtype:PCIe traddr:0000:81:00.0");

  ASSERT_TRUE(storage::parse_spdk_target_spec("spdk:nvme:0000:81:00.0", &spec));
  EXPECT_EQ(spec.mode, storage::SpdkTargetMode::kNvmePcie);
  EXPECT_EQ(spec.transport_id, "trtype:PCIe traddr:0000:81:00.0");

  EXPECT_FALSE(storage::parse_spdk_target_spec("", &spec));
  EXPECT_FALSE(storage::parse_spdk_target_spec("spdk:", &spec));
  EXPECT_EQ(storage::parse_storage_io_engine_kind("spdk_bdev"),
            storage::StorageIoEngineKind::kSpdk);
  EXPECT_EQ(storage::parse_storage_io_engine_kind("spdk_nvme"),
            storage::StorageIoEngineKind::kSpdk);

  // Scatter-gather iov write + iov read through SpdkBdevIoEngine!
  MockSpdkTarget target;
  target.disk.assign(1024 * 1024, 0);
  target.block_size = 4096;
  g_mock_spdk = &target;

  auto ops = make_mock_spdk_ops();
  storage::StorageIoEngineOptions opts;
  opts.kind = storage::StorageIoEngineKind::kSpdk;
  opts.device_path = "spdk:bdev:Nvme0n1";
  opts.logical_block_size = 4096;
  storage::SpdkBdevIoEngine eng(opts, &ops);
  ASSERT_EQ(eng.init(), 0);
  EXPECT_EQ(eng.target_spec().mode, storage::SpdkTargetMode::kBdev);
  EXPECT_EQ(eng.target_spec().target_name, "Nvme0n1");

  std::string seg0 = make_pattern_bytes(4096, 0xA1);
  std::string seg1 = make_pattern_bytes(4096, 0xB2);
  struct iovec wiov[2] = {
      {seg0.data(), seg0.size()},
      {seg1.data(), seg1.size()},
  };
  storage::StorageIoRequest wreq;
  wreq.op = storage::StorageIoRequest::Op::kWrite;
  wreq.offset = 8192;
  wreq.iov = wiov;
  wreq.iovcnt = 2;
  ASSERT_EQ(eng.submit_batch(&wreq, 1), 1);
  EXPECT_EQ(wreq.result, 8192);

  std::string rseg0(4096, '\0'), rseg1(4096, '\0');
  struct iovec riov[2] = {
      {rseg0.data(), rseg0.size()},
      {rseg1.data(), rseg1.size()},
  };
  storage::StorageIoRequest rreq;
  rreq.op = storage::StorageIoRequest::Op::kRead;
  rreq.offset = 8192;
  rreq.iov = riov;
  rreq.iovcnt = 2;
  ASSERT_EQ(eng.submit_batch(&rreq, 1), 1);
  EXPECT_EQ(rreq.result, 8192);
  EXPECT_EQ(rseg0, seg0);
  EXPECT_EQ(rseg1, seg1);

  const std::string sj = eng.stats_json();
  EXPECT_NE(sj.find("\"target_mode\":\"bdev\""), std::string::npos);
  EXPECT_NE(sj.find("\"sgl_ops\":2"), std::string::npos);
  std::string prom;
  eng.append_prometheus_metrics(prom, "ossfs2_test");
  EXPECT_NE(prom.find("ossfs2_test_io_engine_sgl_ops_total{engine=\"spdk\"} 2"),
            std::string::npos);

  eng.close();
  g_mock_spdk = nullptr;
}

// 21. SPDK Phase 1: Extended URI parser (uring/aio/malloc), poll mode parser &
//     SpdkRuntimeEnv external DMA region registry (SHM zero-copy bridge).
TEST(StorageIoEngineTest, SpdkRuntimeEnv_ExtendedUriParserAndDmaRegionRegistry) {
  storage::SpdkTargetSpec spec;
  ASSERT_TRUE(
      storage::parse_spdk_target_spec("spdk:uring:/dev/nvme0n1", &spec));
  EXPECT_EQ(spec.mode, storage::SpdkTargetMode::kBdevUring);
  EXPECT_EQ(spec.backing_path, "/dev/nvme0n1");
  EXPECT_EQ(spec.block_size_hint, 4096u);
  EXPECT_NE(spec.target_name.find("Uring_"), std::string::npos);

  ASSERT_TRUE(
      storage::parse_spdk_target_spec("spdk:uring:/dev/sdb:512", &spec));
  EXPECT_EQ(spec.mode, storage::SpdkTargetMode::kBdevUring);
  EXPECT_EQ(spec.backing_path, "/dev/sdb");
  EXPECT_EQ(spec.block_size_hint, 512u);

  ASSERT_TRUE(storage::parse_spdk_target_spec(
      "spdk:aio:/var/cache/disk.img:4096", &spec));
  EXPECT_EQ(spec.mode, storage::SpdkTargetMode::kBdevAio);
  EXPECT_EQ(spec.backing_path, "/var/cache/disk.img");
  EXPECT_EQ(spec.block_size_hint, 4096u);

  ASSERT_TRUE(
      storage::parse_spdk_target_spec("spdk:malloc:Malloc0:64:4096", &spec));
  EXPECT_EQ(spec.mode, storage::SpdkTargetMode::kBdevMalloc);
  EXPECT_EQ(spec.target_name, "Malloc0");
  EXPECT_EQ(spec.malloc_size_mb, 64u);
  EXPECT_EQ(spec.block_size_hint, 4096u);

  EXPECT_FALSE(storage::parse_spdk_target_spec("spdk:malloc:BadOnlyName", &spec));
  EXPECT_FALSE(storage::parse_spdk_target_spec("spdk:malloc:Zero:0", &spec));
  EXPECT_FALSE(storage::parse_spdk_target_spec("spdk:uring:", &spec));

  EXPECT_EQ(storage::parse_spdk_poll_mode("hybrid"),
            storage::SpdkPollMode::kHybrid);
  EXPECT_EQ(storage::parse_spdk_poll_mode("polling"),
            storage::SpdkPollMode::kPolling);
  EXPECT_EQ(storage::parse_spdk_poll_mode("interrupt"),
            storage::SpdkPollMode::kInterrupt);

  // External DMA memory region registry with custom register/unregister hooks:
  static std::atomic<int> g_mem_reg_calls{0};
  static std::atomic<int> g_mem_unreg_calls{0};
  g_mem_reg_calls.store(0);
  g_mem_unreg_calls.store(0);

  storage::SpdkOps mem_ops;
  mem_ops.mem_register = [](void *, size_t) -> int {
    g_mem_reg_calls.fetch_add(1);
    return 0;
  };
  mem_ops.mem_unregister = [](void *, size_t) -> int {
    g_mem_unreg_calls.fetch_add(1);
    return 0;
  };

  void *region = nullptr;
  ASSERT_EQ(::posix_memalign(&region, 4096, 65536), 0);
  auto &env = storage::SpdkRuntimeEnv::global();
  const size_t base_bytes = env.registered_dma_bytes();

  ASSERT_EQ(env.register_dma_region(region, 65536, &mem_ops), 0);
  EXPECT_EQ(g_mem_reg_calls.load(), 1);
  EXPECT_TRUE(env.is_dma_registered(region, 65536));
  EXPECT_TRUE(env.is_dma_registered(static_cast<char *>(region) + 4096, 8192));
  EXPECT_FALSE(env.is_dma_registered(static_cast<char *>(region) + 65536, 4096));
  EXPECT_EQ(env.registered_dma_bytes(), base_bytes + 65536u);

  // Idempotent re-register should not double count
  ASSERT_EQ(env.register_dma_region(region, 65536, &mem_ops), 0);
  EXPECT_EQ(g_mem_reg_calls.load(), 1);
  EXPECT_EQ(env.registered_dma_bytes(), base_bytes + 65536u);

  env.unregister_dma_region(region, 65536, &mem_ops);
  EXPECT_EQ(g_mem_unreg_calls.load(), 1);
  EXPECT_FALSE(env.is_dma_registered(region, 65536));
  EXPECT_EQ(env.registered_dma_bytes(), base_bytes);
  std::free(region);
}

// 22. SPDK Phase 2: Dedicated multi-reactor thread affinity + 8-thread
//     concurrent stress across Hybrid / Polling / Interrupt modes + WRR.
TEST(StorageIoEngineTest,
     SpdkReactor_MultiThreadConcurrentAffinityAndPollModes) {
  struct AffinityReactorCtx {
    uint32_t reactor_id = 0;
    std::thread::id owner_tid;
    bool interrupt_mode = false;
    uint8_t qprio = 0;
    std::vector<MockSpdkTarget::PendingOp> pending;
  };
  struct AffinityMock {
    std::mutex mu;
    std::vector<uint8_t> disk;
    uint32_t block_size = 4096;
    std::thread::id open_tid;
    std::thread::id close_tid;
    std::atomic<uint64_t> affinity_violations{0};
    std::atomic<uint64_t> reactor_submits{0};
    std::atomic<uint64_t> dma_allocs{0};
    std::atomic<uint64_t> dma_frees{0};
  };
  static AffinityMock *s_am = nullptr;

  storage::SpdkOps ops;
  ops.dma_zmalloc = [](size_t sz, size_t align, uint64_t *) -> void * {
    s_am->dma_allocs.fetch_add(1);
    void *p = nullptr;
    size_t a = std::max<size_t>(align, 4096);
    size_t r = ((sz + a - 1) / a) * a;
    if (::posix_memalign(&p, a, r) != 0) return nullptr;
    std::memset(p, 0, r);
    return p;
  };
  ops.dma_free = [](void *p) {
    s_am->dma_frees.fetch_add(1);
    std::free(p);
  };
  ops.open_target = [](const char *, uint32_t, void **h_out, uint64_t *cap_out,
                       uint32_t *bs_out) -> int {
    s_am->open_tid = std::this_thread::get_id();
    *h_out = s_am;
    *cap_out = s_am->disk.size();
    *bs_out = s_am->block_size;
    return 0;
  };
  ops.close_target = [](void *h) {
    auto *m = static_cast<AffinityMock *>(h);
    m->close_tid = std::this_thread::get_id();
  };
  ops.create_reactor_context = [](void *, uint32_t rid, bool intr,
                                  uint8_t qprio) -> void * {
    auto *c = new AffinityReactorCtx();
    c->reactor_id = rid;
    c->owner_tid = std::this_thread::get_id();
    c->interrupt_mode = intr;
    c->qprio = qprio;
    return c;
  };
  ops.destroy_reactor_context = [](void *h, void *rctx) {
    auto *m = static_cast<AffinityMock *>(h);
    auto *c = static_cast<AffinityReactorCtx *>(rctx);
    if (c->owner_tid != std::this_thread::get_id()) {
      m->affinity_violations.fetch_add(1);
    }
    delete c;
  };
  ops.submit_read_on_reactor = [](void *h, void *rctx, void *buf, uint64_t off,
                                  size_t len, storage::SpdkOps::CompletionFn cb,
                                  void *cb_ctx) -> int {
    auto *m = static_cast<AffinityMock *>(h);
    auto *c = static_cast<AffinityReactorCtx *>(rctx);
    if (c->owner_tid != std::this_thread::get_id()) {
      m->affinity_violations.fetch_add(1);
    }
    m->reactor_submits.fetch_add(1);
    {
      std::lock_guard<std::mutex> lk(m->mu);
      if (off + len > m->disk.size()) return -ENOSPC;
      std::memcpy(buf, m->disk.data() + off, len);
    }
    c->pending.push_back({cb, cb_ctx, 0});
    return 0;
  };
  ops.submit_write_on_reactor = [](void *h, void *rctx, const void *buf,
                                   uint64_t off, size_t len,
                                   storage::SpdkOps::CompletionFn cb,
                                   void *cb_ctx) -> int {
    auto *m = static_cast<AffinityMock *>(h);
    auto *c = static_cast<AffinityReactorCtx *>(rctx);
    if (c->owner_tid != std::this_thread::get_id()) {
      m->affinity_violations.fetch_add(1);
    }
    m->reactor_submits.fetch_add(1);
    {
      std::lock_guard<std::mutex> lk(m->mu);
      if (off + len > m->disk.size()) return -ENOSPC;
      std::memcpy(m->disk.data() + off, buf, len);
    }
    c->pending.push_back({cb, cb_ctx, 0});
    return 0;
  };
  ops.poll_reactor = [](void *h, void *rctx, uint32_t max_c,
                        uint32_t) -> int {
    auto *m = static_cast<AffinityMock *>(h);
    auto *c = static_cast<AffinityReactorCtx *>(rctx);
    if (c->owner_tid != std::this_thread::get_id()) {
      m->affinity_violations.fetch_add(1);
    }
    const size_t take = std::min<size_t>(max_c, c->pending.size());
    std::vector<MockSpdkTarget::PendingOp> ready(
        c->pending.begin(), c->pending.begin() + take);
    c->pending.erase(c->pending.begin(), c->pending.begin() + take);
    for (auto &op : ready) {
      if (op.cb) op.cb(op.ctx, op.status);
    }
    return static_cast<int>(ready.size());
  };
  ops.submit_read = [](void *, void *, uint64_t, size_t,
                       storage::SpdkOps::CompletionFn, void *) -> int {
    return -ENOSYS;
  };
  ops.submit_write = [](void *, const void *, uint64_t, size_t,
                        storage::SpdkOps::CompletionFn, void *) -> int {
    return -ENOSYS;
  };
  ops.poll_completions = [](void *, uint32_t) -> int { return 0; };

  const std::thread::id caller_tid = std::this_thread::get_id();

  for (auto mode : {storage::SpdkPollMode::kHybrid,
                    storage::SpdkPollMode::kPolling,
                    storage::SpdkPollMode::kInterrupt}) {
    AffinityMock mock;
    mock.disk.assign(2ULL * 1024 * 1024, 0);
    s_am = &mock;

    storage::StorageIoEngineOptions opts;
    opts.kind = storage::StorageIoEngineKind::kSpdk;
    opts.device_path = "spdk:bdev:NvmeAffinity0";
    opts.io_depth = 16;
    opts.spdk_poll_mode = mode;
    opts.spdk_reactor_threads = 2;
    opts.spdk_enable_wrr = (mode == storage::SpdkPollMode::kHybrid);
    opts.spdk_interrupt_wait_us = 100;

    {
      storage::SpdkIoEngine eng(opts, &ops);
      ASSERT_EQ(eng.init(), 0);
      EXPECT_EQ(eng.reactor_count(), 2u);
      EXPECT_EQ(eng.poll_mode(), mode);
      EXPECT_NE(mock.open_tid, caller_tid);
      EXPECT_EQ(eng.health_check(), 0);

      // 8 concurrent FUSE/P2P caller threads writing & reading disjoint ranges:
      constexpr int kThreads = 8;
      constexpr int kIters = 16;
      constexpr size_t kChunk = 8192;
      std::atomic<int> failures{0};
      std::vector<std::thread> threads;
      for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t]() {
          for (int it = 0; it < kIters; ++it) {
            uint64_t off =
                static_cast<uint64_t>(t * kIters + it) * kChunk;
            std::string pat =
                make_pattern_bytes(kChunk, static_cast<uint8_t>(t * 17 + it));
            auto prio = (t % 2 == 0)
                            ? storage::IoPriority::kForegroundRead
                            : storage::IoPriority::kAsyncWriteback;
            if (eng.pwrite(0, off, pat.data(), pat.size(), prio) !=
                static_cast<ssize_t>(kChunk)) {
              failures.fetch_add(1);
              return;
            }
            std::string got(kChunk, '\0');
            if (eng.pread(0, off, got.data(), got.size(), prio) !=
                    static_cast<ssize_t>(kChunk) ||
                got != pat) {
              failures.fetch_add(1);
              return;
            }
          }
        });
      }
      for (auto &th : threads) th.join();
      EXPECT_EQ(failures.load(), 0);
      EXPECT_EQ(mock.reactor_submits.load(),
                static_cast<uint64_t>(kThreads * kIters * 2));
      EXPECT_EQ(eng.inflight_ops(), 0u);

      const std::string sj = eng.stats_json();
      EXPECT_NE(sj.find(std::string("\"poll_mode\":\"") +
                        storage::spdk_poll_mode_name(mode) + "\""),
                std::string::npos);
      EXPECT_NE(sj.find("\"reactors\":2"), std::string::npos);
      eng.close();
    }

    // Strict SPDK single-thread affinity: open & close on exact same Reactor 0
    // thread, and zero affinity violations across every submit/poll/destroy!
    EXPECT_EQ(mock.open_tid, mock.close_tid);
    EXPECT_EQ(mock.affinity_violations.load(), 0u);
    EXPECT_EQ(mock.dma_allocs.load(), mock.dma_frees.load());
    s_am = nullptr;
  }
}

// 23. SPDK Phase 2: DMA zero-copy (pool + registered SHM) vs transparent
//     pooled DMA bounce for unregistered heap buffers + native SGL readv/writev.
TEST(StorageIoEngineTest, SpdkReactor_DmaZeroCopyVsBounceAndNativeSgl) {
  struct DmaSglMock {
    std::mutex mu;
    std::vector<uint8_t> disk;
    uint32_t block_size = 4096;
    std::vector<MockSpdkTarget::PendingOp> pending;
    std::atomic<uint64_t> readv_calls{0};
    std::atomic<uint64_t> writev_calls{0};
    std::atomic<uint64_t> dma_allocs{0};
    std::atomic<uint64_t> dma_frees{0};
  };
  static DmaSglMock *s_dm = nullptr;

  storage::SpdkOps ops;
  ops.dma_zmalloc = [](size_t sz, size_t align, uint64_t *) -> void * {
    s_dm->dma_allocs.fetch_add(1);
    void *p = nullptr;
    size_t a = std::max<size_t>(align, 4096);
    size_t r = ((sz + a - 1) / a) * a;
    if (::posix_memalign(&p, a, r) != 0) return nullptr;
    std::memset(p, 0, r);
    return p;
  };
  ops.dma_free = [](void *p) {
    s_dm->dma_frees.fetch_add(1);
    std::free(p);
  };
  ops.open_target = [](const char *, uint32_t, void **h_out, uint64_t *cap_out,
                       uint32_t *bs_out) -> int {
    *h_out = s_dm;
    *cap_out = s_dm->disk.size();
    *bs_out = s_dm->block_size;
    return 0;
  };
  ops.close_target = [](void *) {};
  ops.supports_sgl = [](void *) -> bool { return true; };
  ops.submit_read = [](void *h, void *buf, uint64_t off, size_t len,
                       storage::SpdkOps::CompletionFn cb, void *ctx) -> int {
    auto *m = static_cast<DmaSglMock *>(h);
    std::lock_guard<std::mutex> lk(m->mu);
    std::memcpy(buf, m->disk.data() + off, len);
    m->pending.push_back({cb, ctx, 0});
    return 0;
  };
  ops.submit_write = [](void *h, const void *buf, uint64_t off, size_t len,
                        storage::SpdkOps::CompletionFn cb, void *ctx) -> int {
    auto *m = static_cast<DmaSglMock *>(h);
    std::lock_guard<std::mutex> lk(m->mu);
    std::memcpy(m->disk.data() + off, buf, len);
    m->pending.push_back({cb, ctx, 0});
    return 0;
  };
  ops.submit_readv = [](void *h, const struct iovec *iov, int iovcnt,
                        uint64_t off, size_t, storage::SpdkOps::CompletionFn cb,
                        void *ctx) -> int {
    auto *m = static_cast<DmaSglMock *>(h);
    m->readv_calls.fetch_add(1);
    std::lock_guard<std::mutex> lk(m->mu);
    size_t pos = static_cast<size_t>(off);
    for (int i = 0; i < iovcnt; ++i) {
      std::memcpy(iov[i].iov_base, m->disk.data() + pos, iov[i].iov_len);
      pos += iov[i].iov_len;
    }
    m->pending.push_back({cb, ctx, 0});
    return 0;
  };
  ops.submit_writev = [](void *h, const struct iovec *iov, int iovcnt,
                         uint64_t off, size_t,
                         storage::SpdkOps::CompletionFn cb, void *ctx) -> int {
    auto *m = static_cast<DmaSglMock *>(h);
    m->writev_calls.fetch_add(1);
    std::lock_guard<std::mutex> lk(m->mu);
    size_t pos = static_cast<size_t>(off);
    for (int i = 0; i < iovcnt; ++i) {
      std::memcpy(m->disk.data() + pos, iov[i].iov_base, iov[i].iov_len);
      pos += iov[i].iov_len;
    }
    m->pending.push_back({cb, ctx, 0});
    return 0;
  };
  ops.poll_completions = [](void *h, uint32_t max_c) -> int {
    auto *m = static_cast<DmaSglMock *>(h);
    std::vector<MockSpdkTarget::PendingOp> ready;
    {
      std::lock_guard<std::mutex> lk(m->mu);
      size_t take = std::min<size_t>(max_c, m->pending.size());
      ready.assign(m->pending.begin(), m->pending.begin() + take);
      m->pending.erase(m->pending.begin(), m->pending.begin() + take);
    }
    for (auto &op : ready) {
      if (op.cb) op.cb(op.ctx, op.status);
    }
    return static_cast<int>(ready.size());
  };

  DmaSglMock mock;
  mock.disk.assign(1024 * 1024, 0);
  s_dm = &mock;

  storage::StorageIoEngineOptions opts;
  opts.kind = storage::StorageIoEngineKind::kSpdk;
  opts.device_path = "spdk:bdev:NvmeDma0";

  {
    storage::SpdkIoEngine eng(opts, &ops);
    ASSERT_EQ(eng.init(), 0);

    // Case A: Pooled DMA buffer -> zero-copy!
    storage::AlignedBufferGuard pbuf(eng.buffer_pool(), 8192);
    ASSERT_TRUE(pbuf.valid());
    std::string patA = make_pattern_bytes(8192, 0x22);
    std::memcpy(pbuf.data(), patA.data(), 8192);
    storage::StorageIoRequest reqA;
    reqA.op = storage::StorageIoRequest::Op::kWrite;
    reqA.offset = 0;
    reqA.buf = pbuf.data();
    reqA.length = 8192;
    ASSERT_EQ(eng.submit_batch(&reqA, 1), 1);
    EXPECT_EQ(reqA.result, 8192);
    EXPECT_EQ(eng.dma_zero_copy_ops(), 1u);
    EXPECT_EQ(eng.dma_bounce_ops(), 0u);

    // Case B: External SHM-style registered region -> zero-copy!
    void *shm_reg = nullptr;
    ASSERT_EQ(::posix_memalign(&shm_reg, 4096, 16384), 0);
    ASSERT_EQ(storage::SpdkRuntimeEnv::global().register_dma_region(shm_reg,
                                                                    16384),
              0);
    storage::StorageIoRequest reqB;
    reqB.op = storage::StorageIoRequest::Op::kRead;
    reqB.offset = 0;
    reqB.buf = shm_reg;
    reqB.length = 8192;
    ASSERT_EQ(eng.submit_batch(&reqB, 1), 1);
    EXPECT_EQ(reqB.result, 8192);
    EXPECT_EQ(std::memcmp(shm_reg, patA.data(), 8192), 0);
    EXPECT_EQ(eng.dma_zero_copy_ops(), 2u);
    EXPECT_EQ(eng.dma_bounce_ops(), 0u);

    // Case C: Unregistered aligned heap buffer -> transparent DMA bounce!
    void *heap_buf = nullptr;
    ASSERT_EQ(::posix_memalign(&heap_buf, 4096, 8192), 0);
    std::string patC = make_pattern_bytes(8192, 0x77);
    std::memcpy(heap_buf, patC.data(), 8192);
    storage::StorageIoRequest reqCw;
    reqCw.op = storage::StorageIoRequest::Op::kWrite;
    reqCw.offset = 16384;
    reqCw.buf = heap_buf;
    reqCw.length = 8192;
    ASSERT_EQ(eng.submit_batch(&reqCw, 1), 1);
    EXPECT_EQ(reqCw.result, 8192);
    EXPECT_EQ(eng.dma_bounce_ops(), 1u);

    std::memset(heap_buf, 0, 8192);
    storage::StorageIoRequest reqCr;
    reqCr.op = storage::StorageIoRequest::Op::kRead;
    reqCr.offset = 16384;
    reqCr.buf = heap_buf;
    reqCr.length = 8192;
    ASSERT_EQ(eng.submit_batch(&reqCr, 1), 1);
    EXPECT_EQ(reqCr.result, 8192);
    EXPECT_EQ(std::memcmp(heap_buf, patC.data(), 8192), 0);
    EXPECT_EQ(eng.dma_bounce_ops(), 2u);
    std::free(heap_buf);

    // Case D: Native zero-copy SGL readv/writev using DMA-registered SHM slices!
    std::string s0 = make_pattern_bytes(4096, 0xC1);
    std::string s1 = make_pattern_bytes(4096, 0xD2);
    std::memcpy(shm_reg, s0.data(), 4096);
    std::memcpy(static_cast<char *>(shm_reg) + 4096, s1.data(), 4096);
    struct iovec wiov[2] = {
        {shm_reg, 4096},
        {static_cast<char *>(shm_reg) + 4096, 4096},
    };
    storage::StorageIoRequest sglW;
    sglW.op = storage::StorageIoRequest::Op::kWrite;
    sglW.offset = 32768;
    sglW.iov = wiov;
    sglW.iovcnt = 2;
    ASSERT_EQ(eng.submit_batch(&sglW, 1), 1);
    EXPECT_EQ(sglW.result, 8192);
    EXPECT_EQ(mock.writev_calls.load(), 1u);
    EXPECT_EQ(eng.native_sgl_ops(), 1u);

    std::memset(static_cast<char *>(shm_reg) + 8192, 0, 8192);
    struct iovec riov[2] = {
        {static_cast<char *>(shm_reg) + 8192, 4096},
        {static_cast<char *>(shm_reg) + 12288, 4096},
    };
    storage::StorageIoRequest sglR;
    sglR.op = storage::StorageIoRequest::Op::kRead;
    sglR.offset = 32768;
    sglR.iov = riov;
    sglR.iovcnt = 2;
    ASSERT_EQ(eng.submit_batch(&sglR, 1), 1);
    EXPECT_EQ(sglR.result, 8192);
    EXPECT_EQ(mock.readv_calls.load(), 1u);
    EXPECT_EQ(eng.native_sgl_ops(), 2u);
    EXPECT_EQ(std::memcmp(static_cast<char *>(shm_reg) + 8192, s0.data(), 4096),
              0);
    EXPECT_EQ(
        std::memcmp(static_cast<char *>(shm_reg) + 12288, s1.data(), 4096), 0);

    storage::SpdkRuntimeEnv::global().unregister_dma_region(shm_reg, 16384);
    std::free(shm_reg);
    pbuf.reset();
    eng.close();
  }
  EXPECT_EQ(mock.dma_allocs.load(), mock.dma_frees.load());
  s_dm = nullptr;
}

// 24. SPDK Phase 3: Priority preemption + in-flight I/O watchdog timeout
//     (verifies late hardware callbacks never UAF or leak under ASan+LSan).
TEST(StorageIoEngineTest, SpdkReactor_PriorityPreemptionAndIoTimeoutWatchdog) {
  struct TimeoutMock {
    std::mutex mu;
    std::atomic<bool> stall_completions{false};
    std::vector<MockSpdkTarget::PendingOp> pending;
    std::vector<uint64_t> submitted_offsets;
  };
  static TimeoutMock *s_tm = nullptr;

  storage::SpdkOps ops;
  ops.open_target = [](const char *, uint32_t, void **h_out, uint64_t *cap_out,
                       uint32_t *bs_out) -> int {
    *h_out = s_tm;
    *cap_out = 1024 * 1024;
    *bs_out = 4096;
    return 0;
  };
  ops.close_target = [](void *h) {
    // Drain any stalled late callbacks during target teardown (simulating NVMe
    // qpair abort) to prove late completion after timeout is 100% UAF-free.
    auto *m = static_cast<TimeoutMock *>(h);
    std::vector<MockSpdkTarget::PendingOp> late;
    {
      std::lock_guard<std::mutex> lk(m->mu);
      late.swap(m->pending);
    }
    for (auto &op : late) {
      if (op.cb) op.cb(op.ctx, -ECANCELED);
    }
  };
  ops.submit_read = [](void *h, void *, uint64_t off, size_t,
                       storage::SpdkOps::CompletionFn cb, void *ctx) -> int {
    auto *m = static_cast<TimeoutMock *>(h);
    std::lock_guard<std::mutex> lk(m->mu);
    m->submitted_offsets.push_back(off);
    m->pending.push_back({cb, ctx, 0});
    return 0;
  };
  ops.submit_write = [](void *h, const void *, uint64_t off, size_t,
                        storage::SpdkOps::CompletionFn cb, void *ctx) -> int {
    auto *m = static_cast<TimeoutMock *>(h);
    std::lock_guard<std::mutex> lk(m->mu);
    m->submitted_offsets.push_back(off);
    m->pending.push_back({cb, ctx, 0});
    return 0;
  };
  ops.poll_completions = [](void *h, uint32_t max_c) -> int {
    auto *m = static_cast<TimeoutMock *>(h);
    if (m->stall_completions.load(std::memory_order_acquire)) return 0;
    std::vector<MockSpdkTarget::PendingOp> ready;
    {
      std::lock_guard<std::mutex> lk(m->mu);
      size_t take = std::min<size_t>(max_c, m->pending.size());
      ready.assign(m->pending.begin(), m->pending.begin() + take);
      m->pending.erase(m->pending.begin(), m->pending.begin() + take);
    }
    for (auto &op : ready) {
      if (op.cb) op.cb(op.ctx, op.status);
    }
    return static_cast<int>(ready.size());
  };

  TimeoutMock mock;
  s_tm = &mock;

  storage::StorageIoEngineOptions opts;
  opts.kind = storage::StorageIoEngineKind::kSpdk;
  opts.device_path = "spdk:bdev:NvmeTimeout0";
  opts.io_depth = 2;
  opts.spdk_poll_mode = storage::SpdkPollMode::kHybrid;
  opts.spdk_reactor_threads = 1;
  opts.spdk_io_timeout_ms = 40;

  storage::SpdkIoEngine eng(opts, &ops);
  ASSERT_EQ(eng.init(), 0);

  // 1. Mixed-priority batch: low-priority writes queued BEFORE foreground read
  //    in the same batch -> foreground read jumps ahead (preempts)!
  storage::AlignedBufferGuard b0(eng.buffer_pool(), 4096);
  storage::StorageIoRequest mixed[3];
  mixed[0].op = storage::StorageIoRequest::Op::kWrite;
  mixed[0].offset = 4096;
  mixed[0].buf = b0.data();
  mixed[0].length = 4096;
  mixed[0].priority = storage::IoPriority::kBackgroundGc;

  mixed[1].op = storage::StorageIoRequest::Op::kWrite;
  mixed[1].offset = 8192;
  mixed[1].buf = b0.data();
  mixed[1].length = 4096;
  mixed[1].priority = storage::IoPriority::kAsyncWriteback;

  mixed[2].op = storage::StorageIoRequest::Op::kRead;
  mixed[2].offset = 12288;
  mixed[2].buf = b0.data();
  mixed[2].length = 4096;
  mixed[2].priority = storage::IoPriority::kForegroundRead;

  ASSERT_EQ(eng.submit_batch(mixed, 3), 3);
  EXPECT_EQ(mixed[2].result, 4096);
  ASSERT_EQ(mock.submitted_offsets.size(), 3u);
  // Foreground read (offset 12288) MUST be submitted first before background writes!
  EXPECT_EQ(mock.submitted_offsets[0], 12288u);
  EXPECT_GE(eng.priority_preempt_ops(), 1u);

  // 2. Stalled hardware -> watchdog settles with -ETIMEDOUT cleanly!
  mock.stall_completions.store(true, std::memory_order_release);
  {
    storage::StorageIoRequest stalled;
    stalled.op = storage::StorageIoRequest::Op::kRead;
    stalled.offset = 0;
    stalled.buf = b0.data();
    stalled.length = 4096;
    ASSERT_EQ(eng.submit_batch(&stalled, 1), 1);
    EXPECT_EQ(stalled.result, -ETIMEDOUT);
  }
  // Notice `stalled` has already gone out of scope! Now release late callback
  // AND close engine -> proves zero UAF / zero leak!
  EXPECT_GE(eng.io_timeouts(), 1u);
  mock.stall_completions.store(false, std::memory_order_release);
  b0.reset();
  eng.close();
  s_tm = nullptr;
}

// 25. SPDK Phase 3: SPDK_BDEV_EVENT_REMOVE hot-remove fail-open +
//     SlidingBypassIoDecorator circuit breaker integration.
TEST(StorageIoEngineTest, SpdkReactor_HotRemoveEventFailOpenWithSlidingBypass) {
  struct HotRemoveMock {
    storage::SpdkOps::EventFn cb = nullptr;
    void *cb_ctx = nullptr;
    std::atomic<bool> removed{false};
  };
  static HotRemoveMock *s_hm = nullptr;

  storage::SpdkOps ops;
  ops.open_target = [](const char *, uint32_t, void **h_out, uint64_t *cap_out,
                       uint32_t *bs_out) -> int {
    *h_out = s_hm;
    *cap_out = 1024 * 1024;
    *bs_out = 4096;
    return 0;
  };
  ops.close_target = [](void *) {};
  ops.set_event_cb = [](void *h, storage::SpdkOps::EventFn cb,
                        void *ctx) -> int {
    auto *m = static_cast<HotRemoveMock *>(h);
    m->cb = cb;
    m->cb_ctx = ctx;
    return 0;
  };
  ops.health_check = [](void *h) -> int {
    auto *m = static_cast<HotRemoveMock *>(h);
    return m->removed.load() ? -ENODEV : 0;
  };
  ops.submit_read = [](void *h, void *, uint64_t, size_t,
                       storage::SpdkOps::CompletionFn cb, void *ctx) -> int {
    auto *m = static_cast<HotRemoveMock *>(h);
    if (m->removed.load()) return -ENODEV;
    if (cb) cb(ctx, 0);
    return 0;
  };
  ops.submit_write = [](void *h, const void *, uint64_t, size_t,
                        storage::SpdkOps::CompletionFn cb, void *ctx) -> int {
    auto *m = static_cast<HotRemoveMock *>(h);
    if (m->removed.load()) return -ENODEV;
    if (cb) cb(ctx, 0);
    return 0;
  };
  ops.poll_completions = [](void *, uint32_t) -> int { return 0; };

  HotRemoveMock mock;
  s_hm = &mock;

  storage::StorageIoEngineOptions opts;
  opts.kind = storage::StorageIoEngineKind::kSpdk;
  opts.device_path = "spdk:bdev:NvmeHotRemove0";
  auto spdk_eng = std::make_shared<storage::SpdkIoEngine>(opts, &ops);
  ASSERT_EQ(spdk_eng->init(), 0);
  ASSERT_NE(mock.cb, nullptr);
  EXPECT_EQ(spdk_eng->health_check(), 0);

  auto bypass =
      std::make_shared<storage::SlidingBypassIoDecorator>(spdk_eng, 50);

  // Trigger SPDK_BDEV_EVENT_REMOVE (hot-remove / NVMe link down):
  mock.removed.store(true);
  mock.cb(static_cast<int>(storage::SpdkEventType::kRemove), mock.cb_ctx);

  EXPECT_TRUE(spdk_eng->is_device_removed());
  EXPECT_FALSE(spdk_eng->is_open());
  EXPECT_EQ(spdk_eng->health_check(), -ENODEV);

  // Subsequent I/O fails fast with -ENODEV and trips SlidingBypassIoDecorator!
  std::string buf(4096, '\0');
  EXPECT_EQ(bypass->pread(0, 0, buf.data(), buf.size()), -ENODEV);

  const std::string sj = spdk_eng->stats_json();
  EXPECT_NE(sj.find("\"device_removed\":true"), std::string::npos);
  std::string prom;
  spdk_eng->append_prometheus_metrics(prom, "ossfs2_test");
  EXPECT_NE(prom.find("ossfs2_test_io_engine_device_removed{engine=\"spdk\"} 1"),
            std::string::npos);

  spdk_eng->close();
  s_hm = nullptr;
}

// 26. E2E Integration: StripedChunkBlockEngine over 2x SpdkIoEngine shards ->
//     LocalSsdTier -> UDS stats_json -> SPDK_BDEV_EVENT_REMOVE shard isolation
//     -> clean restart & SuperBlock recovery on surviving SPDK shard.
TEST(StorageIoEngineTest,
     StripedChunkBlockOverSpdk_HotRemoveFailOpenStatsAndRecovery) {
  struct MultiDiskSpdkMock {
    std::mutex mu;
    std::vector<uint8_t> disk;
    uint32_t block_size = 4096;
    std::vector<MockSpdkTarget::PendingOp> pending;
    storage::SpdkOps::EventFn event_cb = nullptr;
    void *event_ctx = nullptr;
    std::atomic<bool> removed{false};
  };
  static std::unordered_map<std::string, MultiDiskSpdkMock *> s_disks;

  storage::SpdkOps ops;
  ops.dma_zmalloc = [](size_t sz, size_t align, uint64_t *) -> void * {
    void *p = nullptr;
    size_t a = std::max<size_t>(align, 4096);
    size_t r = ((sz + a - 1) / a) * a;
    if (::posix_memalign(&p, a, r) != 0) return nullptr;
    std::memset(p, 0, r);
    return p;
  };
  ops.dma_free = [](void *p) { std::free(p); };
  ops.open_target = [](const char *spec, uint32_t, void **h_out,
                       uint64_t *cap_out, uint32_t *bs_out) -> int {
    auto it = s_disks.find(spec ? std::string(spec) : std::string());
    if (it == s_disks.end() || !it->second) return -ENOENT;
    *h_out = it->second;
    *cap_out = it->second->disk.size();
    *bs_out = it->second->block_size;
    return 0;
  };
  ops.close_target = [](void *) {};
  ops.set_event_cb = [](void *h, storage::SpdkOps::EventFn cb,
                        void *ctx) -> int {
    auto *d = static_cast<MultiDiskSpdkMock *>(h);
    d->event_cb = cb;
    d->event_ctx = ctx;
    return 0;
  };
  ops.submit_read = [](void *h, void *buf, uint64_t off, size_t len,
                       storage::SpdkOps::CompletionFn cb, void *ctx) -> int {
    auto *d = static_cast<MultiDiskSpdkMock *>(h);
    if (d->removed.load(std::memory_order_acquire)) return -ENODEV;
    std::lock_guard<std::mutex> lk(d->mu);
    if (off + len > d->disk.size()) return -ENOSPC;
    std::memcpy(buf, d->disk.data() + off, len);
    d->pending.push_back({cb, ctx, 0});
    return 0;
  };
  ops.submit_write = [](void *h, const void *buf, uint64_t off, size_t len,
                        storage::SpdkOps::CompletionFn cb, void *ctx) -> int {
    auto *d = static_cast<MultiDiskSpdkMock *>(h);
    if (d->removed.load(std::memory_order_acquire)) return -ENODEV;
    std::lock_guard<std::mutex> lk(d->mu);
    if (off + len > d->disk.size()) return -ENOSPC;
    std::memcpy(d->disk.data() + off, buf, len);
    d->pending.push_back({cb, ctx, 0});
    return 0;
  };
  ops.submit_flush = [](void *h, storage::SpdkOps::CompletionFn cb,
                        void *ctx) -> int {
    auto *d = static_cast<MultiDiskSpdkMock *>(h);
    if (d->removed.load(std::memory_order_acquire)) return -ENODEV;
    std::lock_guard<std::mutex> lk(d->mu);
    d->pending.push_back({cb, ctx, 0});
    return 0;
  };
  ops.submit_unmap = [](void *h, uint64_t, uint64_t,
                        storage::SpdkOps::CompletionFn cb, void *ctx) -> int {
    auto *d = static_cast<MultiDiskSpdkMock *>(h);
    if (d->removed.load(std::memory_order_acquire)) return -ENODEV;
    std::lock_guard<std::mutex> lk(d->mu);
    d->pending.push_back({cb, ctx, 0});
    return 0;
  };
  ops.poll_completions = [](void *h, uint32_t max_c) -> int {
    auto *d = static_cast<MultiDiskSpdkMock *>(h);
    std::vector<MockSpdkTarget::PendingOp> ready;
    {
      std::lock_guard<std::mutex> lk(d->mu);
      size_t take = std::min<size_t>(max_c, d->pending.size());
      ready.assign(d->pending.begin(), d->pending.begin() + take);
      d->pending.erase(d->pending.begin(), d->pending.begin() + take);
    }
    for (auto &op : ready) {
      if (op.cb) op.cb(op.ctx, op.status);
    }
    return static_cast<int>(ready.size());
  };

  constexpr uint64_t kDiskCap = 4ULL * 1024 * 1024;
  constexpr uint64_t kBlockSize = 65536;
  MultiDiskSpdkMock d0, d1;
  d0.disk.assign(kDiskCap, 0);
  d1.disk.assign(kDiskCap, 0);
  s_disks.clear();
  s_disks["spdk:bdev:NvmeStripe0"] = &d0;
  s_disks["spdk:bdev:NvmeStripe1"] = &d1;

  auto make_spdk_shard = [&](const std::string &uri) {
    storage::StorageIoEngineOptions io_opts;
    io_opts.kind = storage::StorageIoEngineKind::kSpdk;
    io_opts.device_path = uri;
    io_opts.io_depth = 32;
    io_opts.spdk_poll_mode = storage::SpdkPollMode::kHybrid;
    io_opts.spdk_reactor_threads = 1;
    auto spdk = std::make_shared<storage::SpdkIoEngine>(io_opts, &ops);
    EXPECT_EQ(spdk->init(), 0);
    auto bypass = std::make_shared<storage::SlidingBypassIoDecorator>(spdk, 50);
    auto metric = std::make_shared<storage::MetricIoEngineDecorator>(bypass);

    engine::ChunkBlockCacheEngine::Options copts;
    copts.block_size = kBlockSize;
    copts.max_bytes = kDiskCap;
    copts.verify_crc32c = true;
    copts.enable_bg_reclaim = false;
    copts.async_meta_flush = false;
    auto cb = std::make_shared<engine::ChunkBlockCacheEngine>(metric, copts);
    EXPECT_EQ(cb->init(), 0);
    return std::make_pair(spdk, cb);
  };

  auto [spdk0, cb0] = make_spdk_shard("spdk:bdev:NvmeStripe0");
  auto [spdk1, cb1] = make_spdk_shard("spdk:bdev:NvmeStripe1");

  std::vector<engine::StripedChunkBlockEngine::ShardConfig> shards = {
      {"spdk:bdev:NvmeStripe0", cb0},
      {"spdk:bdev:NvmeStripe1", cb1},
  };
  auto striped = std::make_shared<engine::StripedChunkBlockEngine>(shards);
  ASSERT_EQ(striped->init(), 0);
  EXPECT_EQ(striped->healthy_shard_count(), 2u);

  LocalSsdTier tier(striped);
  ASSERT_EQ(tier.init(), 0);

  // Put 12 blocks across both SPDK shards and track which shard owns each key.
  constexpr size_t kBlocks = 12;
  std::vector<TierCacheKey> shard0_keys, shard1_keys;
  std::vector<std::string> shard0_pats, shard1_pats;
  for (size_t i = 0; i < kBlocks; ++i) {
    auto k = make_key("/spdk_stripe/file.bin", "v1", kBlocks * kBlockSize,
                      kBlockSize, i);
    std::string pat = make_pattern_bytes(kBlockSize, static_cast<uint8_t>(0x30 + i));
    ASSERT_EQ(tier.put_block(k, pat.data(), pat.size()), 0);
    if (striped->shard_index_for(k) == 0) {
      shard0_keys.push_back(k);
      shard0_pats.push_back(pat);
    } else {
      shard1_keys.push_back(k);
      shard1_pats.push_back(pat);
    }
  }
  ASSERT_FALSE(shard0_keys.empty());
  ASSERT_FALSE(shard1_keys.empty());

  // Verify UDS ssd-status JSON exposes nested SPDK Reactor stats for both shards!
  const std::string pre_json = tier.engine_stats_json();
  EXPECT_NE(pre_json.find("\"engine\":\"spdk\""), std::string::npos);
  EXPECT_NE(pre_json.find("\"poll_mode\":\"hybrid\""), std::string::npos);
  EXPECT_NE(pre_json.find("\"dma_zero_copy_ops\":"), std::string::npos);
  EXPECT_NE(pre_json.find("\"device_removed\":false"), std::string::npos);

  // Hot-remove SPDK shard 1 -> instant shard isolation without blocking FUSE!
  ASSERT_NE(d1.event_cb, nullptr);
  d1.removed.store(true, std::memory_order_release);
  d1.event_cb(static_cast<int>(storage::SpdkEventType::kRemove), d1.event_ctx);

  EXPECT_EQ(striped->healthy_shard_count(), 1u);
  EXPECT_TRUE(striped->is_healthy());
  EXPECT_TRUE(spdk1->is_device_removed());
  EXPECT_FALSE(spdk0->is_device_removed());

  const std::string post_json = tier.engine_stats_json();
  EXPECT_NE(post_json.find("\"device_removed\":true"), std::string::npos);

  // Reads on removed shard1 fail-open cleanly (-ENOENT).
  std::string buf(kBlockSize, '\0');
  EXPECT_EQ(tier.read_block(shard1_keys[0], 0, buf.data(), buf.size(), nullptr),
            -ENOENT);

  // Surviving shard0 continues serving 100% reads accurately!
  for (size_t i = 0; i < shard0_keys.size(); ++i) {
    std::string got(kBlockSize, '\0');
    ASSERT_EQ(
        tier.read_block(shard0_keys[i], 0, got.data(), got.size(), nullptr),
        static_cast<ssize_t>(kBlockSize));
    EXPECT_EQ(got, shard0_pats[i]);
  }

  // Clean shutdown & cold-restart recovery on persisted SPDK disk 0!
  striped->shutdown();
  spdk0->close();
  spdk1->close();

  auto [spdk0_re, cb0_re] = make_spdk_shard("spdk:bdev:NvmeStripe0");
  for (size_t i = 0; i < shard0_keys.size(); ++i) {
    std::string got(kBlockSize, '\0');
    ASSERT_EQ(cb0_re->read_block(shard0_keys[i], 0, got.data(), got.size(),
                                 nullptr),
              static_cast<ssize_t>(kBlockSize));
    EXPECT_EQ(got, shard0_pats[i]);
  }
  cb0_re->shutdown();
  spdk0_re->close();
  s_disks.clear();
}

// 27. CloudDriveConfig SPDK options JSON parse + clamping + lossless round-trip.
TEST(StorageIoEngineTest, CloudDriveConfig_SpdkOptionsJsonRoundTrip) {
  const std::string raw_json = R"({
    "provider": "s3",
    "s3_endpoint": "http://127.0.0.1:9000",
    "s3_bucket": "spdk-test-bucket",
    "s3_access_key": "ak",
    "s3_secret_key": "sk",
    "ssd_cache_engine": "chunk_block",
    "ssd_io_engine": "spdk",
    "ssd_device_path": "spdk:json:/etc/spdk/bdev.json:Nvme0n1",
    "ssd_spdk_poll_mode": "polling",
    "ssd_spdk_reactors": 4,
    "ssd_spdk_mem_mb": 1024,
    "ssd_spdk_io_timeout_ms": 2500,
    "ssd_spdk_enable_wrr": true
  })";
  clouddrive::CloudDriveConfig cfg;
  std::string err;
  ASSERT_EQ(clouddrive::parse_cloud_drive_config(raw_json, &cfg, &err), 0)
      << err;
  EXPECT_EQ(cfg.ssd_cache_engine, "chunk_block");
  EXPECT_EQ(cfg.ssd_io_engine, "spdk");
  EXPECT_EQ(cfg.ssd_device_path, "spdk:json:/etc/spdk/bdev.json:Nvme0n1");
  EXPECT_EQ(cfg.ssd_spdk_poll_mode, "polling");
  EXPECT_EQ(cfg.ssd_spdk_reactors, 4u);
  EXPECT_EQ(cfg.ssd_spdk_mem_mb, 1024u);
  EXPECT_EQ(cfg.ssd_spdk_io_timeout_ms, 2500u);
  EXPECT_TRUE(cfg.ssd_spdk_enable_wrr);

  const std::string serialized = cfg.to_json();
  EXPECT_NE(serialized.find("\"ssd_spdk_poll_mode\": \"polling\""),
            std::string::npos);
  EXPECT_NE(serialized.find("\"ssd_spdk_reactors\": 4"), std::string::npos);
  EXPECT_NE(serialized.find("\"ssd_spdk_mem_mb\": 1024"), std::string::npos);
  EXPECT_NE(serialized.find("\"ssd_spdk_io_timeout_ms\": 2500"),
            std::string::npos);
  EXPECT_NE(serialized.find("\"ssd_spdk_enable_wrr\": true"),
            std::string::npos);

  clouddrive::CloudDriveConfig cfg2;
  ASSERT_EQ(clouddrive::parse_cloud_drive_config(serialized, &cfg2, &err), 0)
      << err;
  EXPECT_EQ(cfg2.ssd_spdk_poll_mode, "polling");
  EXPECT_EQ(cfg2.ssd_spdk_reactors, 4u);
  EXPECT_EQ(cfg2.ssd_spdk_mem_mb, 1024u);
  EXPECT_EQ(cfg2.ssd_spdk_io_timeout_ms, 2500u);
  EXPECT_TRUE(cfg2.ssd_spdk_enable_wrr);
}

// 28. Milestone 3A: ChunkBlockCacheEngine boot_epoch + CrcVerifyMode::kOncePerBoot
//     lazy verification AND IStorageIoEngine::pread() bilateral 2-edge bounce.
TEST(StorageIoEngineTest,
     Milestone3A_OncePerBootLazyCrc_And_BilateralBouncePread) {
  // 1. Bilateral 2-edge bounce scatter-gather on aligned-interior direct pread.
  std::string dir = make_temp_dir("m3a_bilat");
  storage::StorageIoEngineOptions io_opts;
  io_opts.kind = storage::StorageIoEngineKind::kPosixDirect;
  io_opts.device_path = dir + "/direct.dat";
  io_opts.capacity_bytes = 256 * 1024;
  io_opts.direct_io = true;
  io_opts.create_if_missing = true;
  io_opts.allow_direct_io_fallback = true;
  auto direct_io = storage::create_storage_io_engine(io_opts);
  ASSERT_NE(direct_io, nullptr);

  // Also explicitly verify on an aligned-only MemoryBlockIoEngine so the
  // bilateral 2-edge bounce path is exercised even when /tmp is tmpfs.
  auto strict_aligned_io =
      std::make_shared<storage::MemoryBlockIoEngine>(256 * 1024, 4096, true);
  ASSERT_EQ(strict_aligned_io->init(), 0);

  std::string full = make_pattern_bytes(65536, 0x42);
  ASSERT_EQ(direct_io->pwrite(0, 0, full.data(), full.size()),
            static_cast<ssize_t>(full.size()));
  ASSERT_EQ(strict_aligned_io->pwrite(0, 0, full.data(), full.size()),
            static_cast<ssize_t>(full.size()));

  // Allocate 4K-aligned user buffer; read [137 .. 137 + 20000) into (buf + 137)
  // so interior [4096..16384) maps zero-copy into aligned (buf + 4096)!
  void *raw_aligned = nullptr;
  ASSERT_EQ(::posix_memalign(&raw_aligned, 4096, 32768), 0);
  for (storage::IStorageIoEngine *eng_ptr :
       {direct_io.get(), static_cast<storage::IStorageIoEngine *>(
                             strict_aligned_io.get())}) {
    std::memset(raw_aligned, 0, 32768);
    char *dst_slice = static_cast<char *>(raw_aligned) + 137;
    ssize_t rn = eng_ptr->pread(0, 137, dst_slice, 20000);
    ASSERT_EQ(rn, 20000);
    EXPECT_EQ(std::memcmp(dst_slice, full.data() + 137, 20000), 0);

    // Aligned offset + unaligned length (head_slice == 0, tail_slice > 0).
    std::memset(raw_aligned, 0, 32768);
    ssize_t rn2 = eng_ptr->pread(0, 4096, raw_aligned, 12345);
    ASSERT_EQ(rn2, 12345);
    EXPECT_EQ(std::memcmp(raw_aligned, full.data() + 4096, 12345), 0);

    // Unaligned destination buffer with large span (fallback full bounce).
    std::vector<char> unaligned_buf(10000, 0);
    ssize_t rn3 = eng_ptr->pread(0, 513, unaligned_buf.data(), unaligned_buf.size());
    ASSERT_EQ(rn3, static_cast<ssize_t>(unaligned_buf.size()));
    EXPECT_EQ(std::memcmp(unaligned_buf.data(), full.data() + 513,
                          unaligned_buf.size()),
              0);
  }
  std::free(raw_aligned);
  strict_aligned_io->close();
  direct_io->close();
  cleanup_dir(dir);

  // 2. ChunkBlockCacheEngine CrcVerifyMode::kOncePerBoot across restart.
  auto mem_io =
      std::make_shared<storage::MemoryBlockIoEngine>(2ULL * 1024 * 1024);
  ASSERT_EQ(mem_io->init(), 0);

  engine::ChunkBlockCacheEngine::Options copts;
  copts.block_size = 65536;
  copts.max_bytes = 2ULL * 1024 * 1024;
  copts.verify_crc32c = true;
  copts.crc_verify_mode = engine::ChunkBlockCacheEngine::CrcVerifyMode::kOncePerBoot;
  copts.read_cache_blocks = 0;  // hit storage path directly each read
  copts.enable_bg_reclaim = false;
  copts.async_meta_flush = false;

  TierCacheKey k{"s3:b", "/boot_crc.bin", "v1", 65536, 65536, 0};
  std::string blk = make_pattern_bytes(65536, 0x77);
  {
    engine::ChunkBlockCacheEngine eng(mem_io, copts);
    ASSERT_EQ(eng.init(), 0);
    EXPECT_GT(eng.boot_epoch_sec(), 0u);
    ASSERT_EQ(eng.put_block(k, blk.data(), blk.size()), 0);
    // Freshly written in this boot -> already verified, read skips CRC!
    std::string out(65536, '\0');
    TierReadContext ctx;
    ASSERT_EQ(eng.read_block(k, 0, out.data(), out.size(), &ctx), 65536);
    EXPECT_EQ(out, blk);
    EXPECT_GE(eng.crc_lazy_skips(), 1u);
    eng.shutdown();
  }

  // Re-open (simulating new boot): 1st read MUST verify CRC, 2nd read skips!
  {
    engine::ChunkBlockCacheEngine eng2(mem_io, copts);
    ASSERT_EQ(eng2.init(), 0);
    EXPECT_GT(eng2.boot_epoch_sec(), 0u);
    std::string out(65536, '\0');
    TierReadContext ctx;
    ASSERT_EQ(eng2.read_block(k, 0, out.data(), out.size(), &ctx), 65536);
    EXPECT_EQ(out, blk);
    EXPECT_EQ(eng2.crc_lazy_skips(), 0u);  // 1st read verified CRC!

    ASSERT_EQ(eng2.read_block(k, 0, out.data(), out.size(), &ctx), 65536);
    EXPECT_EQ(out, blk);
    EXPECT_EQ(eng2.crc_lazy_skips(), 1u);  // 2nd read skipped CRC!
    eng2.shutdown();
  }
}

// 29. Milestone 3B: Heterogeneous weighted NVMe striping, high-priority slot
//     reservation, per-scope SSD byte quota, and SeqCutoffAdmissionPolicy.
TEST(StorageIoEngineTest,
     Milestone3B_WeightedStriping_HighPrioReserve_ScopeQuota_And_SeqCutoff) {
  // 1. Weighted striping (weight 3 vs weight 1 -> ~75% vs ~25% routing).
  auto make_mem_chunk = [](uint64_t cap) {
    auto io = std::make_shared<storage::MemoryBlockIoEngine>(cap);
    io->init();
    engine::ChunkBlockCacheEngine::Options co;
    co.block_size = 65536;
    co.max_bytes = cap;
    co.enable_bg_reclaim = false;
    co.async_meta_flush = false;
    return std::make_shared<engine::ChunkBlockCacheEngine>(io, co);
  };
  std::vector<engine::StripedChunkBlockEngine::ShardConfig> cfgs;
  cfgs.push_back({"fast_nvme", make_mem_chunk(2ULL * 1024 * 1024), 3});
  cfgs.push_back({"small_nvme", make_mem_chunk(1ULL * 1024 * 1024), 1});
  engine::StripedChunkBlockEngine striped(std::move(cfgs));
  ASSERT_EQ(striped.init(), 0);
  size_t s0_cnt = 0, s1_cnt = 0;
  for (uint64_t b = 0; b < 400; ++b) {
    TierCacheKey k{"s3:b", "/w.bin", "v1", 400 * 65536ULL, 65536, b};
    if (striped.shard_index_for(k) == 0) {
      ++s0_cnt;
    } else {
      ++s1_cnt;
    }
  }
  EXPECT_GT(s0_cnt, 240u);
  EXPECT_LT(s1_cnt, 160u);
  EXPECT_GT(s1_cnt, 40u);
  striped.shutdown();

  // Also test LocalSsdTier `:weight` CSV parsing across 2 directories.
  std::string wdir = make_temp_dir("m3b_wcsv");
  {
    LocalSsdTier::Options lopts;
    lopts.cache_engine = engine::DiskCacheEngineKind::kChunkBlock;
    lopts.io_engine = storage::StorageIoEngineKind::kPosixBuffered;
    lopts.dir = wdir + "/d0:3," + wdir + "/d1:1";
    lopts.max_bytes = 2ULL * 1024 * 1024;
    lopts.block_size = 65536;
    LocalSsdTier lssd(lopts);
    ASSERT_EQ(lssd.init(), 0);
    EXPECT_TRUE(lssd.is_healthy());
  }
  cleanup_dir(wdir);

  // 2. High-priority slot reservation protects priority=1 blocks against normal
  //    bulk churn, AND per-scope SSD byte quota isolates noisy tenants!
  auto mem_io = std::make_shared<storage::MemoryBlockIoEngine>(800 * 1024);
  ASSERT_EQ(mem_io->init(), 0);

  engine::ChunkBlockCacheEngine::Options co;
  co.block_size = 65536;
  co.max_bytes = 800 * 1024;
  co.high_priority_reserve_pct = 30;  // reserve ~3 slots for priority=1
  co.watermark_l1_pct = 85;
  co.watermark_l2_pct = 95;
  co.enable_bg_reclaim = false;
  co.async_meta_flush = false;
  engine::ChunkBlockCacheEngine eng(mem_io, co);
  ASSERT_EQ(eng.init(), 0);
  eng.set_scope_quota("noisy_tenant", 2ULL * 65536);

  std::string blk(65536, 'H');
  TierReadContext hp_ctx;
  hp_ctx.cache_priority = 1;
  TierCacheKey hp0{"meta", "/footer0.bin", "v1", 65536, 65536, 0};
  TierCacheKey hp1{"meta", "/footer1.bin", "v1", 65536, 65536, 0};
  ASSERT_EQ(eng.put_block(hp0, blk.data(), blk.size(), &hp_ctx), 0);
  ASSERT_EQ(eng.put_block(hp1, blk.data(), blk.size(), &hp_ctx), 0);

  // Flood with 20 normal-priority blocks -> high-priority blocks MUST survive!
  TierReadContext norm_ctx;
  norm_ctx.cache_priority = 0;
  for (uint64_t i = 0; i < 20; ++i) {
    TierCacheKey nk{"bulk", "/scan_" + std::to_string(i), "v1", 65536, 65536, 0};
    ASSERT_EQ(eng.put_block(nk, blk.data(), blk.size(), &norm_ctx), 0);
  }
  EXPECT_TRUE(eng.contains_block(hp0));
  EXPECT_TRUE(eng.contains_block(hp1));

  // Noisy tenant capped at 2 blocks (128 KiB) via per-scope quota!
  for (uint64_t i = 0; i < 6; ++i) {
    TierCacheKey tk{"noisy_tenant", "/t.bin", "v1", 6 * 65536ULL, 65536, i};
    ASSERT_EQ(eng.put_block(tk, blk.data(), blk.size(), &norm_ctx), 0);
  }
  EXPECT_LE(eng.scope_used_bytes("noisy_tenant"), 2ULL * 65536);
  EXPECT_GE(eng.scope_quota_evictions(), 4u);
  eng.shutdown();

  // 3. SeqCutoffAdmissionPolicy admits random/small I/O, rejects long seq scans!
  engine::SeqCutoffAdmissionPolicy::Options sc_opts;
  sc_opts.seq_cutoff_bytes = 3ULL * 65536;  // cutoff after 3 contiguous 64K blocks
  engine::SeqCutoffAdmissionPolicy policy(sc_opts);
  EXPECT_TRUE(policy.should_admit_block(1001, 0, 65536, 1, 0.8));
  EXPECT_TRUE(policy.should_admit_block(1001, 1, 65536, 2, 0.8));
  EXPECT_TRUE(policy.should_admit_block(1001, 2, 65536, 3, 0.8));
  EXPECT_FALSE(policy.should_admit_block(1001, 3, 65536, 4, 0.8));  // > 3 blocks!
  EXPECT_FALSE(policy.should_admit_block(1001, 4, 65536, 5, 0.8));
  // Random jump resets streak and is admitted again!
  EXPECT_TRUE(policy.should_admit_block(1001, 100, 65536, 6, 0.8));
  EXPECT_EQ(policy.rejected(), 2u);
}

}  // namespace
}  // namespace tiered_cache
}  // namespace OssFileSystem

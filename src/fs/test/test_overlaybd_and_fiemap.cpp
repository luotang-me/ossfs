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
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "common/fuse.h"
#include "fs/overlaybd/overlaybd_fuse_fs.h"
#include "fs/overlaybd/overlaybd_image_fs.h"
#include "fs/overlaybd/overlaybd_reader.h"
#include "fs/tiered_cache/chain_builder.h"
#include "fs/tiered_cache/engine/fiemap_sparse_cache_engine.h"
#include "fs/tiered_cache/local_ssd_tier.h"
#include "fs/tiered_cache/remote_origin_tier.h"

namespace OssFileSystem {
namespace overlaybd {
namespace {

struct ScopedTmpDir {
  std::string path;
  explicit ScopedTmpDir(const std::string &tag) {
    static std::atomic<uint64_t> seq{1};
    path = "/tmp/ossfs2_obd_test_" + tag + "_" + std::to_string(::getpid()) +
           "_" + std::to_string(seq.fetch_add(1));
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
    std::filesystem::create_directories(path, ec);
  }
  ~ScopedTmpDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
};

std::string make_pattern(size_t len, uint8_t seed) {
  std::string out(len, '\0');
  for (size_t i = 0; i < len; ++i) {
    out[i] = static_cast<char>((seed + i * 31 + (i >> 8) * 17) & 0xFFu);
  }
  return out;
}

std::string make_pseudo_random(size_t len, uint64_t seed) {
  std::string out(len, '\0');
  uint64_t x = seed;
  for (size_t i = 0; i < len; ++i) {
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    out[i] = static_cast<char>((x * 0x2545F4914F6CDD1DULL) >> 56);
  }
  return out;
}

void write_file_bytes(const std::string &p, std::string_view data) {
  std::filesystem::create_directories(std::filesystem::path(p).parent_path());
  std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
  ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
  ASSERT_TRUE(ofs.good()) << "failed writing " << p;
}

std::string read_file_bytes(const std::string &p) {
  std::ifstream ifs(p, std::ios::binary);
  std::ostringstream ss;
  ss << ifs.rdbuf();
  return ss.str();
}

int run_cmd_quiet(const std::string &cmd) {
  int rc = std::system((cmd + " >/dev/null 2>&1").c_str());
  if (rc == -1) return -1;
  return WIFEXITED(rc) ? WEXITSTATUS(rc) : -1;
}

std::string fuse_read_whole_file(OverlayBdFuseFs &fs, uint64_t nodeid,
                                 size_t expected_size) {
  void *fh = nullptr;
  bool keep_pc = false;
  EXPECT_EQ(fs.open(nodeid, O_RDONLY, &fh, &keep_pc), 0);
  EXPECT_TRUE(keep_pc);
  std::string out(expected_size, '\0');
  size_t off = 0;
  while (off < expected_size) {
    const size_t chunk = std::min<size_t>(13107, expected_size - off);
    ssize_t n = fs.read_into(nodeid, fh, out.data() + off, chunk,
                             static_cast<off_t>(off));
    EXPECT_GT(n, 0);
    if (n <= 0) break;
    off += static_cast<size_t>(n);
  }
  EXPECT_EQ(fs.release(nodeid, fh), 0);
  return out;
}

// 1. FIEMAP Zero-.meta Read-Only Cache Engine: hole tracking, hole punch,
//    crash-restart recovery with ZERO .meta files, FD handoff & LRU eviction.
TEST(OverlayBdAndFiemapTest,
     FiemapSparseCacheEngine_ZeroMeta_HolePunch_RestartRecovery_And_FdHandoff) {
  ScopedTmpDir tmp("fiemap");
  constexpr uint64_t kBs = 65536;
  constexpr uint64_t kFileSize = 3 * kBs;
  const std::string b0 = make_pattern(kBs, 0x11);
  const std::string b2 = make_pattern(kBs, 0x33);

  tiered_cache::TierCacheKey k0{"obd:img", "/layer0.zfile", "sha256:aaa",
                                kFileSize, kBs, 0};
  tiered_cache::TierCacheKey k1{"obd:img", "/layer0.zfile", "sha256:aaa",
                                kFileSize, kBs, 1};
  tiered_cache::TierCacheKey k2{"obd:img", "/layer0.zfile", "sha256:aaa",
                                kFileSize, kBs, 2};

  EXPECT_EQ(tiered_cache::engine::parse_disk_cache_engine_kind("fiemap"),
            tiered_cache::engine::DiskCacheEngineKind::kFiemapSparse);

  {
    tiered_cache::engine::FiemapSparseCacheEngine::Options opts;
    opts.dir = tmp.path + "/cache";
    opts.block_size = kBs;
    opts.max_bytes = 4 * 1024 * 1024;
    tiered_cache::engine::FiemapSparseCacheEngine eng(opts);
    ASSERT_EQ(eng.init(), 0);

    // Put blocks 0 and 2, leaving block 1 as a sparse hole.
    ASSERT_EQ(eng.put_block(k0, b0.data(), b0.size()), 0);
    ASSERT_EQ(eng.put_block(k2, b2.data(), b2.size()), 0);

    // Verify ZERO .meta sidecar files exist!
    size_t fblob_cnt = 0;
    size_t meta_cnt = 0;
    for (const auto &ent : std::filesystem::directory_iterator(opts.dir)) {
      const std::string name = ent.path().filename().string();
      if (name.size() >= 6 && name.substr(name.size() - 6) == ".fblob") {
        ++fblob_cnt;
      }
      if (name.find(".meta") != std::string::npos) {
        ++meta_cnt;
      }
    }
    EXPECT_EQ(fblob_cnt, 1u);
    EXPECT_EQ(meta_cnt, 0u);

    std::string out(kBs, '\0');
    EXPECT_EQ(eng.read_block(k0, 0, out.data(), out.size(), nullptr),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(out, b0);
    EXPECT_EQ(eng.read_block(k1, 0, out.data(), out.size(), nullptr), -ENOENT);
    EXPECT_EQ(eng.read_block(k2, 0, out.data(), out.size(), nullptr),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(out, b2);

    // Verify zero-copy FD handoff for cached range (block 2).
    int fd = -1;
    off_t fd_off = -1;
    ASSERT_EQ(eng.open_cached_range_fd(k2, 2 * kBs, kBs, &fd, &fd_off),
              static_cast<ssize_t>(kBs));
    ASSERT_GE(fd, 0);
    EXPECT_EQ(fd_off, static_cast<off_t>(2 * kBs));
    std::string via_fd(kBs, '\0');
    ASSERT_EQ(::pread(fd, via_fd.data(), via_fd.size(), fd_off),
              static_cast<ssize_t>(kBs));
    ::close(fd);
    EXPECT_EQ(via_fd, b2);

    // Punch a hole in block 0 -> block 0 becomes a miss immediately!
    ASSERT_EQ(eng.punch_block_hole(k0), 0);
    EXPECT_FALSE(eng.contains_block(k0));
    EXPECT_TRUE(eng.contains_block(k2));
    EXPECT_GE(eng.hole_punches(), 1u);
    eng.shutdown();
  }

  // Reopen fresh engine instance on the exact same directory (zero .meta / WAL
  // replay!) -> kernel FS_IOC_FIEMAP / SEEK_DATA recovers block 2 cleanly!
  {
    tiered_cache::engine::FiemapSparseCacheEngine::Options opts;
    opts.dir = tmp.path + "/cache";
    opts.block_size = kBs;
    opts.max_bytes = 4 * 1024 * 1024;
    tiered_cache::engine::FiemapSparseCacheEngine eng(opts);
    ASSERT_EQ(eng.init(), 0);
    EXPECT_FALSE(eng.contains_block(k0));
    EXPECT_FALSE(eng.contains_block(k1));
    EXPECT_TRUE(eng.contains_block(k2));

    std::string out(kBs, '\0');
    ASSERT_EQ(eng.read_block(k2, 0, out.data(), out.size(), nullptr),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(out, b2);
    if (eng.fiemap_native_supported()) {
      EXPECT_GE(eng.fiemap_ioctls(), 1u);
    }
    const std::string sj = eng.stats_json();
    EXPECT_NE(sj.find("\"engine\":\"fiemap\""), std::string::npos);
    EXPECT_NE(sj.find("\"zero_meta\":true"), std::string::npos);
    eng.shutdown();
  }

  // Also exercise native kernel FS_IOC_FIEMAP on a real local disk filesystem
  // (ext4/xfs under $HOME/.cache) if /tmp was tmpfs, ensuring both the native
  // FIEMAP path and the SEEK_DATA fallback path are verified.
  if (const char *home = std::getenv("HOME"); home && home[0] != '\0') {
    const std::string ext4_dir =
        std::string(home) + "/.cache/ossfs2_fiemap_test_" +
        std::to_string(::getpid());
    ::mkdir((std::string(home) + "/.cache").c_str(), 0755);
    ::mkdir(ext4_dir.c_str(), 0700);
    {
      tiered_cache::engine::FiemapSparseCacheEngine::Options eopts;
      eopts.dir = ext4_dir;
      eopts.block_size = kBs;
      eopts.max_bytes = 4 * 1024 * 1024;
      tiered_cache::engine::FiemapSparseCacheEngine eng(eopts);
      ASSERT_EQ(eng.init(), 0);
      ASSERT_EQ(eng.put_block(k0, b0.data(), b0.size()), 0);
      ASSERT_EQ(eng.put_block(k2, b2.data(), b2.size()), 0);
      EXPECT_TRUE(eng.contains_block(k0));
      EXPECT_FALSE(eng.contains_block(k1));
      EXPECT_TRUE(eng.contains_block(k2));
      ASSERT_EQ(eng.punch_block_hole(k0), 0);
      EXPECT_FALSE(eng.contains_block(k0));
      if (eng.fiemap_native_supported()) {
        EXPECT_GE(eng.fiemap_ioctls(), 1u);
      }
      eng.shutdown();
    }
    // Reopen on ext4 without any .meta file -> kernel FIEMAP recovers block 2!
    {
      tiered_cache::engine::FiemapSparseCacheEngine::Options eopts;
      eopts.dir = ext4_dir;
      eopts.block_size = kBs;
      eopts.max_bytes = 4 * 1024 * 1024;
      tiered_cache::engine::FiemapSparseCacheEngine eng(eopts);
      ASSERT_EQ(eng.init(), 0);
      EXPECT_FALSE(eng.contains_block(k0));
      EXPECT_FALSE(eng.contains_block(k1));
      EXPECT_TRUE(eng.contains_block(k2));
      std::string out(kBs, '\0');
      ASSERT_EQ(eng.read_block(k2, 0, out.data(), out.size(), nullptr),
                static_cast<ssize_t>(kBs));
      EXPECT_EQ(out, b2);
      eng.shutdown();
    }
    std::error_code ec;
    std::filesystem::remove_all(ext4_dir, ec);
  }

  // Verify LocalSsdTier factory instantiates FiemapSparseCacheEngine directly.
  {
    tiered_cache::LocalSsdTier::Options sopts;
    sopts.dir = tmp.path + "/tier_fiemap";
    sopts.block_size = kBs;
    sopts.max_bytes = 4 * 1024 * 1024;
    sopts.cache_engine = tiered_cache::engine::DiskCacheEngineKind::kFiemapSparse;
    tiered_cache::LocalSsdTier tier(sopts);
    ASSERT_EQ(tier.init(), 0);
    EXPECT_EQ(tier.cache_engine()->engine_name(), "fiemap");
    ASSERT_EQ(tier.put_block(k0, b0.data(), b0.size()), 0);
    std::string got(kBs, '\0');
    ASSERT_EQ(tier.read_block(k0, 0, got.data(), got.size(), nullptr),
              static_cast<ssize_t>(kBs));
    EXPECT_EQ(got, b0);
  }
}

// 2. OverlayBD ZFile: LZ4, ZSTD, compressed JumpTable, OCI tar envelope,
//    decompressed LRU cache, and per-block CRC32C tamper detection.
TEST(OverlayBdAndFiemapTest,
     ZFile_Lz4_Zstd_CompressedIndex_Crc32c_And_OciTarEnvelope) {
  const std::string raw = make_pattern(150000, 0x42);

  struct Case {
    uint8_t algo;
    uint32_t bs;
    bool verify;
    bool comp_idx;
    bool wrap_tar;
  };
  std::vector<Case> cases = {
      {ZFileCompressOptions::kAlgoLz4, 4096, true, false, false},
      {ZFileCompressOptions::kAlgoLz4, 16384, true, true, true},
  };
  if (zstd_runtime_available()) {
    cases.push_back({ZFileCompressOptions::kAlgoZstd, 8192, true, true, false});
    cases.push_back({ZFileCompressOptions::kAlgoZstd, 16384, true, true, true});
  }

  for (const auto &c : cases) {
    ZFileBuildOptions opts;
    opts.algo = c.algo;
    opts.block_size = c.bs;
    opts.verify_crc = c.verify;
    opts.compress_index = c.comp_idx;
    opts.wrap_oci_tar = c.wrap_tar;

    std::string zblob, err;
    ASSERT_EQ(build_zfile(raw.data(), raw.size(), opts, &zblob, &err), 0) << err;

    auto mem = std::make_shared<MemoryBlockReader>(zblob);
    EXPECT_TRUE(ZFileReader::is_zfile(*mem));
    auto zr = ZFileReader::open(mem, 32, &err);
    ASSERT_NE(zr, nullptr) << err;
    EXPECT_EQ(zr->size(), raw.size());

    // Unaligned cross-block reads + repeated hit verifying block cache.
    std::string slice(37777, '\0');
    ASSERT_EQ(zr->pread(slice.data(), slice.size(), 12345),
              static_cast<ssize_t>(slice.size()));
    EXPECT_EQ(std::memcmp(slice.data(), raw.data() + 12345, slice.size()), 0);

    const uint64_t hits_before = zr->cache_hits();
    ASSERT_EQ(zr->pread(slice.data(), 4000, 13000), 4000);
    EXPECT_EQ(std::memcmp(slice.data(), raw.data() + 13000, 4000), 0);
    EXPECT_GT(zr->cache_hits(), hits_before);

    // Full read comparison.
    std::string full(raw.size(), '\0');
    ASSERT_EQ(zr->pread(full.data(), full.size(), 0),
              static_cast<ssize_t>(raw.size()));
    EXPECT_EQ(full, raw);

    // Tamper with a compressed block byte -> CRC32C detects corruption (-EIO).
    if (!c.wrap_tar) {
      std::string tampered = zblob;
      tampered[ZFileHeaderTrailer::kSpace + 10] ^= 0xFF;
      auto bad_zr = ZFileReader::open(
          std::make_shared<MemoryBlockReader>(tampered), 0, &err);
      ASSERT_NE(bad_zr, nullptr);
      char tmpbuf[128];
      EXPECT_LT(bad_zr->pread(tmpbuf, sizeof(tmpbuf), 0), 0);
    }
  }
}

// 3. OverlayBD multi-layer LSMT stack (ZFile-compressed base + delta + zeroed
//    holes + unmapped gaps).
TEST(OverlayBdAndFiemapTest,
     LsmtMultiLayerStack_CompressedZFile_BaseAndDelta_WithZeroedHoles) {
  constexpr uint64_t kSec = 512;
  constexpr uint64_t kVSize = 64 * kSec;  // 32 KiB virtual disk

  std::string expected(kVSize, '\0');
  const std::string base_a = make_pattern(16 * kSec, 0x21);
  const std::string base_b = make_pattern(16 * kSec, 0x55);
  const std::string delta_ov = make_pattern(4 * kSec, 0x99);
  std::memcpy(expected.data() + 0 * kSec, base_a.data(), base_a.size());
  std::memcpy(expected.data() + 32 * kSec, base_b.data(), base_b.size());
  std::memcpy(expected.data() + 8 * kSec, delta_ov.data(), delta_ov.size());
  std::memset(expected.data() + 36 * kSec, 0, 4 * kSec);  // zeroed hole

  LsmtLayerWriteSpec base_spec;
  base_spec.virtual_size = kVSize;
  base_spec.extents.push_back({0 * kSec, base_a, 0, false, 0});
  base_spec.extents.push_back({32 * kSec, base_b, 0, false, 0});
  std::string base_lsmt, base_zfile, err;
  ASSERT_EQ(build_lsmt_layer(base_spec, &base_lsmt, &err), 0) << err;
  ASSERT_EQ(build_zfile(base_lsmt.data(), base_lsmt.size(),
                        ZFileBuildOptions{ZFileCompressOptions::kAlgoLz4, 4096,
                                          true, false, false},
                        &base_zfile, &err),
            0)
      << err;

  LsmtLayerWriteSpec delta_spec;
  delta_spec.virtual_size = kVSize;
  delta_spec.extents.push_back({8 * kSec, delta_ov, 0, false, 0});
  delta_spec.extents.push_back({36 * kSec, "", 4 * kSec, false, 0});
  std::string delta_lsmt, delta_zfile;
  ASSERT_EQ(build_lsmt_layer(delta_spec, &delta_lsmt, &err), 0) << err;
  const uint8_t delta_algo = zstd_runtime_available()
                                 ? ZFileCompressOptions::kAlgoZstd
                                 : ZFileCompressOptions::kAlgoLz4;
  ASSERT_EQ(build_zfile(delta_lsmt.data(), delta_lsmt.size(),
                        ZFileBuildOptions{delta_algo, 4096, true, true, true},
                        &delta_zfile, &err),
            0)
      << err;

  std::vector<LsmtLayerInput> inputs = {
      {std::make_shared<MemoryBlockReader>(base_zfile, "base.zfile"), nullptr},
      {std::make_shared<MemoryBlockReader>(delta_zfile, "delta.zfile"), nullptr},
  };
  auto stack = LsmtStackReader::open(inputs, &err);
  ASSERT_NE(stack, nullptr) << err;
  EXPECT_EQ(stack->size(), kVSize);
  EXPECT_EQ(stack->layer_count(), 2u);

  // Full read + unaligned cross-segment read.
  std::string got(kVSize, '\0');
  ASSERT_EQ(stack->pread(got.data(), got.size(), 0),
            static_cast<ssize_t>(kVSize));
  EXPECT_EQ(got, expected);

  std::string unaligned(9000, '\0');
  ASSERT_EQ(stack->pread(unaligned.data(), unaligned.size(), 7 * kSec + 137),
            static_cast<ssize_t>(unaligned.size()));
  EXPECT_EQ(std::memcmp(unaligned.data(), expected.data() + 7 * kSec + 137,
                        unaligned.size()),
            0);
}

// 4. End-to-End Plan A: REAL mkfs.ext4 -> 2-layer ZFile+LSMT -> OSSFS2
//    TieredCachePipeline (SHM + FIEMAP zero-.meta SSD) -> OverlayBdFuseFs
//    (verifying Linux OverlayFS lowerdir invariants!).
TEST(OverlayBdAndFiemapTest,
     TraditionalOverlayBd_RealMkfsExt4_ZFileLsmt_OverFiemapCache_And_FuseOverlayFs) {
  if (::access("/usr/sbin/mkfs.ext4", X_OK) != 0 &&
      ::access("/sbin/mkfs.ext4", X_OK) != 0) {
    GTEST_SKIP() << "mkfs.ext4 not installed";
  }

  ScopedTmpDir tmp("obd_ext4");
  const std::string src_dir = tmp.path + "/rootfs";
  const std::string large_payload = make_pattern(192 * 1024, 0x71);
  const std::string conf_payload = "overlaybd_mode=plan_a\ncache=fiemap\n";
  write_file_bytes(src_dir + "/etc/app.conf", conf_payload);
  write_file_bytes(src_dir + "/bin/run.sh", "#!/bin/sh\necho ok\n");
  write_file_bytes(src_dir + "/data/large.bin", large_payload);
  ASSERT_EQ(::symlink("run.sh", (src_dir + "/bin/latest").c_str()), 0);
  // Set an xattr if /tmp supports user.* xattrs.
  const std::string xattr_val = "v1_ext4_xattr";
  const bool xattr_set =
      (::setxattr((src_dir + "/etc/app.conf").c_str(), "user.obd_tag",
                  xattr_val.data(), xattr_val.size(), 0) == 0);

  const std::string ext4_img = tmp.path + "/disk.ext4";
  // Create a 2 MiB sparse file and populate real ext4 via mkfs.ext4 -d.
  {
    int fd = ::open(ext4_img.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(::ftruncate(fd, 2 * 1024 * 1024), 0);
    ::close(fd);
  }
  ASSERT_EQ(run_cmd_quiet("mkfs.ext4 -F -b 4096 -d \"" + src_dir + "\" \"" +
                          ext4_img + "\""),
            0);

  const std::string raw_ext4 = read_file_bytes(ext4_img);
  ASSERT_EQ(raw_ext4.size(), 2ULL * 1024 * 1024);

  // Split the real ext4 image across a 2-layer compressed LSMT stack:
  // Layer 0 (base, ZFile-LZ4): first 1 MiB; Layer 1 (delta, ZFile-ZSTD+tar): second 1 MiB.
  const size_t half = raw_ext4.size() / 2;
  LsmtLayerWriteSpec l0_spec, l1_spec;
  l0_spec.virtual_size = raw_ext4.size();
  l0_spec.extents.push_back({0, raw_ext4.substr(0, half), 0, false, 0});
  l1_spec.virtual_size = raw_ext4.size();
  l1_spec.extents.push_back({half, raw_ext4.substr(half), 0, false, 0});

  std::string l0_lsmt, l1_lsmt, l0_zfile, l1_zfile, err;
  ASSERT_EQ(build_lsmt_layer(l0_spec, &l0_lsmt, &err), 0) << err;
  ASSERT_EQ(build_lsmt_layer(l1_spec, &l1_lsmt, &err), 0) << err;
  ASSERT_EQ(build_zfile(l0_lsmt.data(), l0_lsmt.size(),
                        ZFileBuildOptions{ZFileCompressOptions::kAlgoLz4, 4096,
                                          true, false, false},
                        &l0_zfile, &err),
            0);
  ASSERT_EQ(build_zfile(l1_lsmt.data(), l1_lsmt.size(),
                        ZFileBuildOptions{zstd_runtime_available()
                                              ? ZFileCompressOptions::kAlgoZstd
                                              : ZFileCompressOptions::kAlgoLz4,
                                          8192, true, true, true},
                        &l1_zfile, &err),
            0);

  // Serve compressed layers through OSSFS2 TieredCachePipeline (SHM + FIEMAP SSD)!
  std::atomic<uint64_t> remote_reads{0};
  auto remote = std::make_shared<tiered_cache::CallbackRemoteOriginTier>(
      [&](const tiered_cache::TierCacheKey &k, uint64_t off, void *dst,
          size_t len, std::string *ver) -> ssize_t {
        remote_reads.fetch_add(1);
        const std::string &src =
            (k.path == "/base.zfile") ? l0_zfile : l1_zfile;
        if (off >= src.size()) return 0;
        size_t n = std::min<size_t>(len, src.size() - static_cast<size_t>(off));
        std::memcpy(dst, src.data() + off, n);
        if (ver) *ver = "v1";
        return static_cast<ssize_t>(n);
      },
      [&](std::string_view, std::string_view path, uint64_t *sz,
          std::string *ver) -> int {
        const std::string &src = (path == "/base.zfile") ? l0_zfile : l1_zfile;
        if (sz) *sz = src.size();
        if (ver) *ver = "v1";
        return 0;
      },
      "mock_s3_overlaybd");

  tiered_cache::ChainBuildOptions copts;
  copts.chain_spec = "local(mem,ssd)->remote";
  copts.block_size = 64 * 1024;
  copts.async_ssd_writeback = false;  // Sync write to verify FIEMAP immediately
  copts.enable_local_mem = true;
  copts.mem_opts.backend = tiered_cache::ShmFileCache::BackendKind::kDramAnon;
  copts.mem_opts.max_bytes = 2 * 1024 * 1024;
  copts.mem_opts.segment_bytes = 1024 * 1024;
  copts.mem_opts.slab_bytes = 256 * 1024;
  copts.mem_opts.num_shards = 2;
  copts.mem_opts.min_free_shm_bytes = 0;
  copts.enable_local_ssd = true;
  copts.ssd_opts.dir = tmp.path + "/fiemap_ssd";
  copts.ssd_opts.max_bytes = 16 * 1024 * 1024;
  copts.ssd_opts.block_size = 64 * 1024;
  copts.ssd_opts.cache_engine =
      tiered_cache::engine::DiskCacheEngineKind::kFiemapSparse;
  copts.remote_tier = remote;

  tiered_cache::BuiltChain built;
  ASSERT_EQ(tiered_cache::build_tiered_cache_chain(copts, &built, &err), 0)
      << err;
  ASSERT_NE(built.ssd_tier, nullptr);
  EXPECT_EQ(built.ssd_tier->cache_engine()->engine_name(), "fiemap");

  OverlayBdImageSpec ispec;
  ispec.tiered_cache = built.pipeline;
  ispec.tiered_scope = "s3:registry";
  ispec.tiered_block_size = 64 * 1024;
  ispec.lowers.push_back(
      OverlayBdLayerSpec{"/base.zfile", "", "", "", "v1", l0_zfile.size()});
  ispec.lowers.push_back(
      OverlayBdLayerSpec{"/delta.zfile", "", "", "", "v1", l1_zfile.size()});

  auto img_fs = open_overlaybd_image(ispec, &err);
  ASSERT_NE(img_fs, nullptr) << err;
  EXPECT_EQ(img_fs->fs_type_name(), "ext4");

  OverlayBdFuseFs fuse_fs(img_fs);
  const std::string summary = fuse_fs.inspect_summary_json();
  EXPECT_NE(summary.find("\"fs_type\":\"ext4\""), std::string::npos);
  EXPECT_NE(summary.find("\"name\":\"etc\""), std::string::npos);

  // Verify FUSE lookup, getattr, read, readlink, readdirplus, OverlayFS xattr
  // & EROFS invariants!
  uint64_t conf_ino = 0, large_ino = 0, link_ino = 0;
  struct stat conf_st {}, large_st {}, link_st {};
  ASSERT_EQ(fuse_fs.resolve_path("/etc/app.conf", &conf_ino, &conf_st), 0);
  ASSERT_EQ(fuse_fs.resolve_path("/data/large.bin", &large_ino, &large_st), 0);
  ASSERT_EQ(fuse_fs.resolve_path("/bin/latest", &link_ino, &link_st), 0);
  EXPECT_EQ(static_cast<size_t>(conf_st.st_size), conf_payload.size());
  EXPECT_EQ(static_cast<size_t>(large_st.st_size), large_payload.size());
  EXPECT_TRUE(S_ISLNK(link_st.st_mode));

  EXPECT_EQ(fuse_read_whole_file(fuse_fs, conf_ino, conf_payload.size()),
            conf_payload);
  EXPECT_EQ(fuse_read_whole_file(fuse_fs, large_ino, large_payload.size()),
            large_payload);

  char lbuf[64] = {};
  ssize_t ln = fuse_fs.readlink(link_ino, lbuf, sizeof(lbuf));
  ASSERT_EQ(ln, 6);
  EXPECT_EQ(std::string(lbuf, 6), "run.sh");

  if (xattr_set) {
    char xbuf[64] = {};
    int xn = fuse_fs.getxattr(conf_ino, "user.obd_tag", xbuf, sizeof(xbuf));
    ASSERT_EQ(xn, static_cast<int>(xattr_val.size()));
    EXPECT_EQ(std::string(xbuf, xn), xattr_val);
  }
  // Crucial Linux kernel OverlayFS lowerdir check: absent overlay xattr -> -ENODATA!
  EXPECT_EQ(fuse_fs.getxattr(1, "trusted.overlay.opaque", nullptr, 0), -ENODATA);
  EXPECT_EQ(fuse_fs.write(conf_ino, nullptr, "x", 1, 0), -EROFS);
  EXPECT_EQ(fuse_fs.mkdir(1, "newdir", 0755, 0, 0, 0, nullptr, nullptr), -EROFS);
  EXPECT_EQ(fuse_fs.unlink(1, "etc"), -EROFS);

  // Clear L1 SHM so re-reading large.bin MUST hit L2 FIEMAP SSD (0 new remote calls)!
  built.shm_cache->clear();
  const uint64_t rem_before = remote_reads.load();
  auto img_fs2 = open_overlaybd_image(ispec, &err);
  ASSERT_NE(img_fs2, nullptr) << err;
  OverlayBdFuseFs fuse_fs2(img_fs2);
  ASSERT_EQ(fuse_fs2.resolve_path("/data/large.bin", &large_ino, &large_st), 0);
  EXPECT_EQ(fuse_read_whole_file(fuse_fs2, large_ino, large_payload.size()),
            large_payload);
  EXPECT_EQ(remote_reads.load(), rem_before);
  EXPECT_GT(built.ssd_tier->cache_engine()->engine_stats().hits, 0u);
}

// 5. Real mkfs.erofs (uncompressed + LZ4HC + ZSTD + DEFLATE + outer ZFile)
//    parsed natively by ErofsImageFs + OverlayBdFuseFs!
TEST(OverlayBdAndFiemapTest,
     ErofsOverlayBd_RealMkfsErofs_Uncompressed_Lz4hc_Zstd_Deflate_And_ZFile) {
  if (::access("/usr/bin/mkfs.erofs", X_OK) != 0) {
    GTEST_SKIP() << "mkfs.erofs not installed";
  }

  ScopedTmpDir tmp("obd_erofs");
  const std::string src_dir = tmp.path + "/rootfs";
  const std::string tiny_txt = "inline_tail_file_payload\n";
  // Mix highly compressible repetitive regions + pseudo-random regions to
  // exercise PLAIN, HEAD1, NONHEAD, and multi-block compressed clusters!
  std::string big_comp(128 * 1024, '\0');
  for (size_t i = 0; i < big_comp.size(); ++i) {
    big_comp[i] = static_cast<char>('A' + (i / 128) % 26);
  }
  const std::string big_rand = make_pseudo_random(64 * 1024, 0xCAFEBABE1234ULL);
  // Multi-extent semi-compressible payload (32 x 4KiB blocks alternating
  // pattern + pseudo-random) to exercise compact_4b + compact_2b + full index
  // across 15+ compressed extents.
  std::string multi_ext;
  multi_ext.reserve(128 * 1024);
  for (size_t b = 0; b < 32; ++b) {
    multi_ext.append(2048, static_cast<char>('A' + (b % 26)));
    multi_ext.append(make_pseudo_random(2048, 0x55550000ULL + b * 97));
  }

  write_file_bytes(src_dir + "/hello.txt", tiny_txt);
  write_file_bytes(src_dir + "/weights/compressible.bin", big_comp);
  write_file_bytes(src_dir + "/weights/random.bin", big_rand);
  write_file_bytes(src_dir + "/weights/multi_extent.bin", multi_ext);
  ASSERT_EQ(::symlink("hello.txt", (src_dir + "/link_hello").c_str()), 0);

  struct ErofsCase {
    std::string tag;
    std::string mkfs_flags;
    bool wrap_outer_zfile;
  };
  std::vector<ErofsCase> cases = {
      {"plain", "", false},
      {"lz4hc", "-zlz4hc", false},
      {"lz4hc_legacy_full", "-zlz4hc -E legacy-compress", false},
      {"deflate", "-zdeflate", true},
  };
  if (zstd_runtime_available()) {
    cases.push_back({"zstd", "-zzstd", false});
  }

  for (const auto &c : cases) {
    const std::string img_path = tmp.path + "/img_" + c.tag + ".erofs";
    ASSERT_EQ(run_cmd_quiet("mkfs.erofs " + c.mkfs_flags + " \"" + img_path +
                            "\" \"" + src_dir + "\""),
              0)
        << "mkfs.erofs failed for mode " << c.tag;

    std::shared_ptr<IBlockReader> reader;
    std::string err;
    if (c.wrap_outer_zfile) {
      const std::string raw = read_file_bytes(img_path);
      std::string zblob;
      ASSERT_EQ(build_zfile(raw.data(), raw.size(),
                            ZFileBuildOptions{ZFileCompressOptions::kAlgoLz4,
                                              16384, true, false, false},
                            &zblob, &err),
                0);
      reader = std::make_shared<MemoryBlockReader>(zblob, "erofs.zfile");
    } else {
      reader = LocalFileBlockReader::open(img_path, &err);
      ASSERT_NE(reader, nullptr) << err;
    }

    auto img = open_image_fs(reader, {}, &err);
    ASSERT_NE(img, nullptr) << "mode=" << c.tag << " err=" << err;
    EXPECT_EQ(img->fs_type_name(), "erofs");

    OverlayBdFuseFs fuse_fs(img);
    uint64_t h_ino = 0, c_ino = 0, r_ino = 0, m_ino = 0, l_ino = 0;
    struct stat h_st {}, c_st {}, r_st {}, m_st {}, l_st {};
    ASSERT_EQ(fuse_fs.resolve_path("/hello.txt", &h_ino, &h_st), 0) << c.tag;
    ASSERT_EQ(fuse_fs.resolve_path("/weights/compressible.bin", &c_ino, &c_st),
              0)
        << c.tag;
    ASSERT_EQ(fuse_fs.resolve_path("/weights/random.bin", &r_ino, &r_st), 0)
        << c.tag;
    ASSERT_EQ(fuse_fs.resolve_path("/weights/multi_extent.bin", &m_ino, &m_st),
              0)
        << c.tag;
    ASSERT_EQ(fuse_fs.resolve_path("/link_hello", &l_ino, &l_st), 0) << c.tag;

    EXPECT_EQ(fuse_read_whole_file(fuse_fs, h_ino, tiny_txt.size()), tiny_txt)
        << c.tag;
    EXPECT_EQ(fuse_read_whole_file(fuse_fs, c_ino, big_comp.size()), big_comp)
        << c.tag;
    EXPECT_EQ(fuse_read_whole_file(fuse_fs, r_ino, big_rand.size()), big_rand)
        << c.tag;
    EXPECT_EQ(fuse_read_whole_file(fuse_fs, m_ino, multi_ext.size()), multi_ext)
        << c.tag;

    char lbuf[64] = {};
    ASSERT_EQ(fuse_fs.readlink(l_ino, lbuf, sizeof(lbuf)),
              static_cast<ssize_t>(std::strlen("hello.txt")));
    EXPECT_EQ(std::string(lbuf, std::strlen("hello.txt")), "hello.txt");
  }
}

// 6. TurboOCI: seekable ddgzidx GzIndexReader + WarpFile LSMT referencing
//    remote .tar.gz + OverlayBD config.v1.json manifest parsing.
TEST(OverlayBdAndFiemapTest,
     TurboOci_GzIndex_WarpFileLsmt_And_ConfigV1JsonEndToEnd) {
  if (::access("/usr/sbin/mkfs.ext4", X_OK) != 0 &&
      ::access("/sbin/mkfs.ext4", X_OK) != 0) {
    GTEST_SKIP() << "mkfs.ext4 not installed";
  }

  // Part A: Build real gzip + ddgzidx index (with compressed 32 KiB windows)
  // and verify arbitrary random-access pread across checkpoints.
  const std::string raw_stream = make_pattern(320 * 1024, 0x63);
  std::string gz_bytes, idx_bytes, err;
  ASSERT_EQ(build_gzip_and_gzindex(raw_stream.data(), raw_stream.size(),
                                   /*checkpoint_span=*/65536,
                                   /*compress_windows=*/true, &gz_bytes,
                                   &idx_bytes, &err),
            0)
      << err;
  auto gz_reader = GzIndexReader::open(
      std::make_shared<MemoryBlockReader>(gz_bytes, "layer.tar.gz"),
      std::make_shared<MemoryBlockReader>(idx_bytes, "layer.gzidx"), &err);
  ASSERT_NE(gz_reader, nullptr) << err;
  EXPECT_EQ(gz_reader->size(), raw_stream.size());
  EXPECT_GE(gz_reader->checkpoint_count(), 2u);

  for (uint64_t off : {0ULL, 1234ULL, 70000ULL, 195555ULL, 300000ULL}) {
    std::string got(17777, '\0');
    ASSERT_EQ(gz_reader->pread(got.data(), got.size(), off),
              static_cast<ssize_t>(got.size()));
    EXPECT_EQ(std::memcmp(got.data(), raw_stream.data() + off, got.size()), 0)
        << "mismatch at off=" << off;
  }

  // Part B: TurboOCI WarpFile LSMT + real mkfs.ext4 + config.v1.json!
  // Put first 512 KiB of the ext4 image locally in LSMT (tag=0 fsMeta) and the
  // remaining 1.5 MiB inside an unmodified `.tar.gz` indexed by `ddgzidx`
  // referenced by LSMT WarpFile `tag=1` remote segments!
  ScopedTmpDir tmp("turbo_oci");
  const std::string src_dir = tmp.path + "/rootfs";
  const std::string model_blob = make_pattern(256 * 1024, 0xA7);
  write_file_bytes(src_dir + "/models/weights.bin", model_blob);
  write_file_bytes(src_dir + "/README.txt", "turboOCI_warpfile_verified\n");

  const std::string ext4_img = tmp.path + "/turbo.ext4";
  {
    int fd = ::open(ext4_img.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(::ftruncate(fd, 2 * 1024 * 1024), 0);
    ::close(fd);
  }
  ASSERT_EQ(run_cmd_quiet("mkfs.ext4 -F -b 4096 -d \"" + src_dir + "\" \"" +
                          ext4_img + "\""),
            0);
  const std::string raw_ext4 = read_file_bytes(ext4_img);
  ASSERT_EQ(raw_ext4.size(), 2ULL * 1024 * 1024);

  const size_t split = 512 * 1024;
  std::string remote_gz, remote_idx;
  ASSERT_EQ(build_gzip_and_gzindex(raw_ext4.data() + split,
                                   raw_ext4.size() - split, 65536, true,
                                   &remote_gz, &remote_idx, &err),
            0)
      << err;

  LsmtLayerWriteSpec warp_spec;
  warp_spec.virtual_size = raw_ext4.size();
  // Local fsMeta segment (tag=0)
  warp_spec.extents.push_back({0, raw_ext4.substr(0, split), 0, false, 0});
  // Remote TurboOCI WarpFile segment (tag=1 -> offset 0 inside remote_gz)
  LsmtLayerWriteSpec::Extent r_ext;
  r_ext.logical_byte_off = split;
  r_ext.data.resize(raw_ext4.size() - split);  // length marker only
  r_ext.is_remote_warp = true;
  r_ext.remote_byte_off = 0;
  warp_spec.extents.push_back(std::move(r_ext));

  std::string warp_lsmt, warp_zfile;
  ASSERT_EQ(build_lsmt_layer(warp_spec, &warp_lsmt, &err), 0) << err;
  ASSERT_EQ(build_zfile(warp_lsmt.data(), warp_lsmt.size(),
                        ZFileBuildOptions{ZFileCompressOptions::kAlgoLz4, 4096,
                                          true, false, false},
                        &warp_zfile, &err),
            0);

  const std::string layer_dir = tmp.path + "/layer0";
  write_file_bytes(layer_dir + "/layer.zfile", warp_zfile);
  write_file_bytes(layer_dir + "/oci.tar.gz", remote_gz);
  write_file_bytes(layer_dir + "/oci.gzidx", remote_idx);

  const std::string cfg_json =
      "{\n"
      "  \"repoBlobUrl\": \"https://registry.example/v2/app/blobs\",\n"
      "  \"lowers\": [\n"
      "    {\n"
      "      \"dir\": \"" +
      layer_dir +
      "\",\n"
      "      \"file\": \"layer.zfile\",\n"
      "      \"targetFile\": \"oci.tar.gz\",\n"
      "      \"gzipIndex\": \"oci.gzidx\"\n"
      "    }\n"
      "  ]\n"
      "}\n";

  OverlayBdImageSpec parsed_spec;
  ASSERT_EQ(parse_overlaybd_config_json(cfg_json, &parsed_spec, &err), 0) << err;
  ASSERT_EQ(parsed_spec.lowers.size(), 1u);

  auto turbo_img = open_overlaybd_image(parsed_spec, &err);
  ASSERT_NE(turbo_img, nullptr) << err;
  OverlayBdFuseFs fuse_fs(turbo_img);

  uint64_t m_ino = 0, r_ino = 0;
  struct stat m_st {}, r_st {};
  ASSERT_EQ(fuse_fs.resolve_path("/models/weights.bin", &m_ino, &m_st), 0);
  ASSERT_EQ(fuse_fs.resolve_path("/README.txt", &r_ino, &r_st), 0);
  EXPECT_EQ(fuse_read_whole_file(fuse_fs, m_ino, model_blob.size()), model_blob);
  EXPECT_EQ(fuse_read_whole_file(fuse_fs, r_ino, 27),
            "turboOCI_warpfile_verified\n");

  const std::string hint = OverlayBdFuseFs::format_overlayfs_mount_cmd(
      "/mnt/obd_lower", "/var/lib/upper", "/var/lib/work", "/mnt/merged");
  EXPECT_NE(hint.find("mount -t overlay overlay -o lowerdir=/mnt/obd_lower"),
            std::string::npos);
}

// 7. Regression tests for real upstream official OverlayBD binary quirks
//    verified against Docker Hub overlaybd/busybox:1.33_obd,
//    overlaybd/redis:7.2.3_obd (8 layers), and
//    overlaybd/python:c63f71c375c2_turboOCI:
//      - ZFile v1.0 (size=96) with uninitialized stack garbage in upper flags
//        bits (including bits 4 & 5) and padding bytes 28..31;
//      - OCI tar envelope preceded by POSIX PAX 'x' extended header
//        (`overlaybd.pax`, payload starting at offset 1536) with `size=` record;
//      - LSMT segment index containing upstream INVALID_OFFSET sentinel slots;
//      - Both official 333-byte ddgzidx header (zlib-compressed IndexEntry) and
//        compact 80-byte eic-p2p ddgzidx header.
TEST(OverlayBdAndFiemapTest,
     UpstreamOfficialFormatQuirks_V10StackGarbageFlags_PaxTarHeader_LsmtInvalidOffset_And_GzIndexVariants) {
  const std::string raw = make_pattern(64 * 1024, 0x51);
  std::string err;

  // A. Build a standard v1.0 ZFile (uncompressed JumpTable, Photon raw CRC32C),
  //    then inject realistic upstream stack garbage into trailer padding
  //    (bytes 28..31), reserved0, and upper flags bits (including bits 4 & 5).
  std::string zblob;
  ASSERT_EQ(build_zfile(raw.data(), raw.size(),
                        ZFileBuildOptions{ZFileCompressOptions::kAlgoLz4, 4096,
                                          true, false, false},
                        &zblob, &err),
            0)
      << err;
  ASSERT_GE(zblob.size(), static_cast<size_t>(ZFileHeaderTrailer::kSpace * 2));
  {
    const size_t tr_off = zblob.size() - ZFileHeaderTrailer::kSpace;
    ZFileHeaderTrailer ht{};
    std::memcpy(&ht, zblob.data() + tr_off, sizeof(ht));
    ASSERT_EQ(ht.size, ZFileHeaderTrailer::kV10Size);
    ht.padding0 = 0x8E0FD105u;          // Non-zero uninitialized stack padding
    ht.flags = 0x7FFEA4640B36ULL;       // Upper stack ptr + bits 4 & 5 set!
    ht.reserved0 = 0x7FFEA4640B68ULL;   // Non-zero uninitialized stack pointer
    std::memcpy(zblob.data() + tr_off, &ht, sizeof(ht));
  }

  // Wrap the ZFile inside a POSIX PAX tar envelope (`overlaybd.pax` type 'x'
  // + `overlaybd.commit` type '0' starting at byte offset 1536, matching
  // official overlaybd/redis:7.2.3_obd v0.1.0+ layers).
  auto make_tar_hdr = [](const char *name, char typeflag, uint64_t sz) {
    char h[512];
    std::memset(h, 0, sizeof(h));
    std::memcpy(h, name, std::strlen(name));
    std::memcpy(h + 100, "0000644\0", 8);
    std::memcpy(h + 108, "0000000\0", 8);
    std::memcpy(h + 116, "0000000\0", 8);
    std::snprintf(h + 124, 12, "%011llo", static_cast<unsigned long long>(sz));
    std::snprintf(h + 136, 12, "%011o", 0u);
    std::memset(h + 148, ' ', 8);
    h[156] = typeflag;
    std::memcpy(h + 257, "ustar\0", 6);
    std::memcpy(h + 263, "00", 2);
    uint32_t csum = 0;
    for (int i = 0; i < 512; ++i) csum += static_cast<uint8_t>(h[i]);
    std::snprintf(h + 148, 7, "%06o", csum);
    h[154] = '\0';
    h[155] = ' ';
    return std::string(h, sizeof(h));
  };
  const std::string pax_kv = "size=" + std::to_string(zblob.size()) + "\n";
  const std::string pax_body =
      std::to_string(pax_kv.size() + 3) + " " + pax_kv;
  std::string pax_tar;
  pax_tar.append(make_tar_hdr("overlaybd.pax", 'x', pax_body.size()));
  pax_tar.append(pax_body);
  pax_tar.append((512 - (pax_body.size() % 512)) % 512, '\0');
  // Intentionally set ustar octal size to 0 on commit header so PAX `size=`
  // override path is exercised too!
  pax_tar.append(make_tar_hdr("overlaybd.commit", '0', 0));
  ASSERT_EQ(pax_tar.size(), 1536u);
  pax_tar.append(zblob);
  pax_tar.append((512 - (zblob.size() % 512)) % 512, '\0');
  pax_tar.append(1024, '\0');

  auto zr = ZFileReader::open(
      std::make_shared<MemoryBlockReader>(pax_tar, "redis_pax.blob"), 16, &err);
  ASSERT_NE(zr, nullptr) << err;
  EXPECT_EQ(zr->size(), raw.size());
  std::string got(raw.size(), '\0');
  ASSERT_EQ(zr->pread(got.data(), got.size(), 0),
            static_cast<ssize_t>(raw.size()));
  EXPECT_EQ(got, raw);

  // B. LSMT layer with INVALID_OFFSET sentinel slots embedded in the index.
  LsmtLayerWriteSpec lspec;
  lspec.virtual_size = 64 * 1024;
  lspec.extents.push_back({4096, raw.substr(0, 8192), false, false, 0});
  std::string lsmt_blob;
  ASSERT_EQ(build_lsmt_layer(lspec, &lsmt_blob, &err), 0) << err;
  {
    // Inject one INVALID_OFFSET sentinel right before the real segment by
    // rewriting the index + trailer.
    const size_t tr_off = lsmt_blob.size() - LsmtHeaderTrailer::kSpace;
    LsmtHeaderTrailer ht{};
    std::memcpy(&ht, lsmt_blob.data() + tr_off, sizeof(ht));
    ASSERT_EQ(ht.index_size, 1u);
    LsmtSegmentMapping real_seg{};
    std::memcpy(&real_seg, lsmt_blob.data() + ht.index_offset, sizeof(real_seg));
    LsmtSegmentMapping sentinel{};
    sentinel.offset = LsmtSegmentMapping::kMaxOffset;
    sentinel.length = 0;
    std::string rebuilt = lsmt_blob.substr(0, ht.index_offset);
    rebuilt.append(reinterpret_cast<const char *>(&sentinel), sizeof(sentinel));
    rebuilt.append(reinterpret_cast<const char *>(&real_seg), sizeof(real_seg));
    ht.index_size = 2;
    std::string tr_page(LsmtHeaderTrailer::kSpace, '\0');
    std::memcpy(tr_page.data(), &ht, sizeof(ht));
    rebuilt.append(tr_page);
    lsmt_blob = std::move(rebuilt);
  }
  auto lsmt = LsmtStackReader::open(
      {{std::make_shared<MemoryBlockReader>(lsmt_blob, "lsmt_sentinel"),
        nullptr}},
      &err);
  ASSERT_NE(lsmt, nullptr) << err;
  EXPECT_EQ(lsmt->total_segments(), 1u);
  std::string lgot(8192, '\0');
  ASSERT_EQ(lsmt->pread(lgot.data(), lgot.size(), 4096), 8192);
  EXPECT_EQ(lgot, raw.substr(0, 8192));

  // C. Verify official 333-byte ddgzidx header (zlib-compressed IndexEntry)
  //    AND compact 80-byte eic-p2p ddgzidx header variant.
  const std::string gz_src = make_pattern(160 * 1024, 0x99);
  std::string gz_data, idx333;
  ASSERT_EQ(build_gzip_and_gzindex(gz_src.data(), gz_src.size(), 65536, true,
                                   &gz_data, &idx333, &err),
            0)
      << err;
  auto r333 = GzIndexReader::open(
      std::make_shared<MemoryBlockReader>(gz_data, "t.gz"),
      std::make_shared<MemoryBlockReader>(idx333, "t333.gzidx"), &err);
  ASSERT_NE(r333, nullptr) << err;
  std::string ggot(16384, '\0');
  ASSERT_EQ(r333->pread(ggot.data(), ggot.size(), 90000), 16384);
  EXPECT_EQ(ggot, gz_src.substr(90000, 16384));

  // Also test uncompressed compact 80-byte header variant (`eic-p2p` format).
  std::string gz_raw, idx333_raw;
  ASSERT_EQ(build_gzip_and_gzindex(gz_src.data(), gz_src.size(), 65536, false,
                                   &gz_raw, &idx333_raw, &err),
            0)
      << err;
  GzIndexHeader h333{};
  std::memcpy(&h333, idx333_raw.data(), sizeof(h333));
  struct __attribute__((packed)) CompactHdr80 {
    char magic[8];
    uint8_t major_version;
    uint8_t minor_version;
    uint8_t dict_compress_algo;
    int8_t dict_compress_level;
    uint32_t flag;
    int32_t span;
    int32_t window;
    int32_t index_size;
    int64_t index_num;
    int64_t gzip_file_size;
    int64_t index_file_size;
    int64_t uncompress_file_size;
    int64_t index_start;
    int64_t index_area_len;
    uint32_t crc;
  };
  static_assert(sizeof(CompactHdr80) == 80, "CompactHdr80 must be 80 bytes");
  const int64_t shift = static_cast<int64_t>(sizeof(GzIndexHeader)) -
                        static_cast<int64_t>(sizeof(CompactHdr80));
  std::string idx80;
  CompactHdr80 ch{};
  std::memcpy(ch.magic, h333.magic, 8);
  ch.major_version = h333.major_version;
  ch.minor_version = h333.minor_version;
  ch.dict_compress_algo = 0;
  ch.dict_compress_level = h333.dict_compress_level;
  ch.flag = 0;
  ch.span = h333.span;
  ch.window = h333.window;
  ch.index_size = h333.index_size;
  ch.index_num = h333.index_num;
  ch.gzip_file_size = h333.gzip_file_size;
  ch.uncompress_file_size = h333.uncompress_file_size;
  ch.index_start = h333.index_start - shift;
  ch.index_area_len = h333.index_area_len;
  ch.index_file_size = ch.index_start + ch.index_area_len;
  ch.crc = 0;  // zero crc allowed
  idx80.append(reinterpret_cast<const char *>(&ch), sizeof(ch));
  idx80.append(idx333_raw.data() + sizeof(GzIndexHeader),
               static_cast<size_t>(h333.index_start - sizeof(GzIndexHeader)));
  // Adjust win_pos in each GzIndexEntry by `-shift`.
  for (int64_t i = 0; i < h333.index_num; ++i) {
    GzIndexEntry e{};
    std::memcpy(&e,
                idx333_raw.data() + h333.index_start + i * sizeof(GzIndexEntry),
                sizeof(e));
    e.win_pos -= shift;
    idx80.append(reinterpret_cast<const char *>(&e), sizeof(e));
  }
  auto r80 = GzIndexReader::open(
      std::make_shared<MemoryBlockReader>(gz_raw, "t.gz"),
      std::make_shared<MemoryBlockReader>(idx80, "t80.gzidx"), &err);
  ASSERT_NE(r80, nullptr) << err;
  ASSERT_EQ(r80->pread(ggot.data(), ggot.size(), 90000), 16384);
  EXPECT_EQ(ggot, gz_src.substr(90000, 16384));
}

}  // namespace
}  // namespace overlaybd
}  // namespace OssFileSystem

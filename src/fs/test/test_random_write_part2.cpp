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


#include "test_random_write_fixture.h"


void Ossfs2RandomWriteTest::verify_read_fresh_after_prefetch_write_cycle() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    // ── Set up an 8 MiB remote object with known OLD content. ──
    std::string filename = "rw_read_fresh_after_prefetch";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, /*size_MB=*/8);
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // Target a 64 KiB window inside chunk 1 (a partial overwrite → the chunk
    // is fetched into staging and marked DIRTY).
    const off_t kTargetOff = 3 * 1024 * 1024;
    const size_t kPatchSize = 64 * 1024;
    std::string old_bytes(kPatchSize, '\0');
    std::string got(kPatchSize, '\0');

    // ── Step 1: open read handle, warm the cache at the target (OLD). ──
    void *handle_r = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDONLY, &handle_r, &unused);
    ASSERT_EQ(r, 0);

    ssize_t n =
        read_from_handle(handle_r, old_bytes.data(), kPatchSize, kTargetOff);
    ASSERT_EQ(n, (ssize_t)kPatchSize) << "warm-up read";

    // ── Step 2: open write handle, overwrite the target with NEW content. ──
    std::string new_bytes = random_string(kPatchSize);
    ASSERT_NE(new_bytes, old_bytes) << "patch must differ to be meaningful";

    void *handle_w = nullptr;
    r = fs_->open(nodeid, O_RDWR, &handle_w, &unused);
    ASSERT_EQ(r, 0);

    auto w = write_to_file_handle(handle_w, new_bytes.data(), kPatchSize,
                                  kTargetOff);
    ASSERT_EQ(w, (ssize_t)kPatchSize);

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle_w)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_TRUE(inode->is_dirty);

    // ── Step 3: read via the read handle *during* the dirty window. ──
    // This enters the random-write route, arms the one-shot drop, and must
    // return NEW data (served from the writer's staging file, cross-handle).
    n = read_from_handle(handle_r, got.data(), kPatchSize, kTargetOff);
    ASSERT_EQ(n, (ssize_t)kPatchSize) << "in-window read";
    EXPECT_EQ(got, new_bytes) << "in-window read must see staged NEW data";

    // ── Step 4: release write handle → flush to OSS, rw_ctx torn down. ──
    r = fs_->release(nodeid, get_file_from_handle(handle_w));
    ASSERT_EQ(r, 0);
    ASSERT_EQ(inode->rw_ctx, nullptr) << "ctx torn down after last writer";
    ASSERT_FALSE(inode->is_dirty) << "inode clean after flush";

    // ── Step 5: read again on the normal cache path. Must be NEW. ──
    // If the drop in step 3 had not run, the stale prefetched OLD block would
    // still be cached on this handle and served here.
    got.assign(kPatchSize, '\0');
    n = read_from_handle(handle_r, got.data(), kPatchSize, kTargetOff);
    ASSERT_EQ(n, (ssize_t)kPatchSize) << "post-flush read";
    EXPECT_EQ(got, new_bytes)
        << "post-flush read served stale prefetched data (drop did not run)";

    r = fs_->release(nodeid, get_file_from_handle(handle_r));
    ASSERT_EQ(r, 0);
  }



  // Read-while-write coverage: with an active dirty window, a concurrent read
  // handle (and the writer's own O_RDWR handle) must see the correct data from
  // every source the router can pick. Finally, after flush + rw_ctx teardown,
void Ossfs2RandomWriteTest::verify_read_while_write_mixed_sources() {
    const uint64_t CS = fs_->options_.random_write_chunk_size;

    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    // ── 8 MiB (== 4 chunks when CS==2MiB) remote object with OLD content. ──
    std::string filename = "rw_read_while_write";
    std::string local_file = test_path_ + filename + ".src";
    const uint64_t kOrigSize = 4 * CS;
    create_random_file(local_file, /*size_MB=*/kOrigSize / (1024 * 1024));
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);

    // Local source is the ground truth for OLD (remote) bytes.
    int src_fd = ::open(local_file.c_str(), O_RDONLY);
    ASSERT_GE(src_fd, 0) << "open src errno=" << errno;
    DEFER(::close(src_fd));
    auto read_src = [&](off_t off, size_t len) {
      std::string s(len, '\0');
      ssize_t g = ::pread(src_fd, s.data(), len, off);
      EXPECT_EQ(g, (ssize_t)len) << "read_src off=" << off;
      return s;
    };
    auto read_fh = [&](void *fh, off_t off, size_t len) {
      std::string s(len, '\0');
      ssize_t g = read_from_handle(fh, s.data(), len, off);
      EXPECT_EQ(g, (ssize_t)len) << "read_fh off=" << off << " len=" << len;
      return s;
    };

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // ── Read handle warms its cache over the whole file (OLD prefetched). ──
    void *handle_r = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDONLY, &handle_r, &unused);
    ASSERT_EQ(r, 0);
    for (uint64_t off = 0; off < kOrigSize; off += CS) {
      std::string warm = read_fh(handle_r, off, 64 * 1024);
      ASSERT_EQ(warm, read_src(off, 64 * 1024)) << "warm off=" << off;
    }

    // ── Open write handle; overwrite the LAST 32 KiB of chunk 1 (NEW). ──
    // Partial overwrite -> chunk 1 becomes DIRTY (staged w/ get-on-write).
    const size_t kNewSize = 32 * 1024;
    const off_t kNewOff = static_cast<off_t>(2 * CS - kNewSize);  // end of chk1
    std::string new_bytes = random_string(kNewSize);

    void *handle_w = nullptr;
    r = fs_->open(nodeid, O_RDWR, &handle_w, &unused);
    ASSERT_EQ(r, 0);
    auto w =
        write_to_file_handle(handle_w, new_bytes.data(), kNewSize, kNewOff);
    ASSERT_EQ(w, (ssize_t)kNewSize);

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle_w)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_TRUE(inode->is_dirty);

    // ── Reads while the window is dirty, via the separate read handle. ──
    // (a) DIRTY: the overwritten bytes -> NEW (from staging).
    EXPECT_EQ(read_fh(handle_r, kNewOff, kNewSize), new_bytes) << "dirty read";
    // (b) DIRTY, non-overwritten part of chunk 1 -> OLD (staged get-on-write).
    EXPECT_EQ(read_fh(handle_r, CS, 4096), read_src(CS, 4096))
        << "dirty chunk untouched remainder";
    // (c) CLEAN chunk 0, never written -> OLD (direct OSS).
    EXPECT_EQ(read_fh(handle_r, 0, 4096), read_src(0, 4096)) << "clean read";
    // (d) Span crossing chunk1(DIRTY)->chunk2(CLEAN): NEW || OLD(chunk2 head).
    EXPECT_EQ(read_fh(handle_r, kNewOff, 2 * kNewSize),
              new_bytes + read_src(2 * CS, kNewSize))
        << "mixed dirty+clean span";
    // (e) The writer's own O_RDWR handle reads its staged data too.
    EXPECT_EQ(read_fh(handle_w, kNewOff, kNewSize), new_bytes)
        << "self read via write handle";

    // ── Sparse extension: write past EOF, opening a hole [kOrigSize, extOff).
    const size_t kExtSize = 16 * 1024;
    const off_t kExtOff = static_cast<off_t>(kOrigSize + 512 * 1024);
    std::string ext_bytes = random_string(kExtSize);
    w = write_to_file_handle(handle_w, ext_bytes.data(), kExtSize, kExtOff);
    ASSERT_EQ(w, (ssize_t)kExtSize);

    const std::string zeros4k(4096, '\0');
    // (f) Hole inside the freshly-extended (DIRTY) chunk -> zeros.
    EXPECT_EQ(read_fh(handle_r, static_cast<off_t>(kOrigSize), 4096), zeros4k)
        << "hole read";
    // (g) The extended payload -> NEW2.
    EXPECT_EQ(read_fh(handle_r, kExtOff, kExtSize), ext_bytes) << "ext read";
    // (h) At/after EOF -> 0 bytes.
    {
      char c = 0;
      ssize_t g = read_from_handle(handle_r, &c, 1,
                                   static_cast<off_t>(kExtOff) + kExtSize);
      EXPECT_EQ(g, 0) << "read at EOF must return 0";
    }

    // ── Flush + tear down the window. ──
    r = fs_->release(nodeid, get_file_from_handle(handle_w));
    ASSERT_EQ(r, 0);
    ASSERT_EQ(inode->rw_ctx, nullptr);
    ASSERT_FALSE(inode->is_dirty);

    // ── Post-flush: same reads on the NORMAL path must stay consistent. ──
    EXPECT_EQ(read_fh(handle_r, kNewOff, kNewSize), new_bytes)
        << "post-flush dirty region stale";
    EXPECT_EQ(read_fh(handle_r, 0, 4096), read_src(0, 4096))
        << "post-flush clean region";
    EXPECT_EQ(read_fh(handle_r, kExtOff, kExtSize), ext_bytes)
        << "post-flush extended payload";
    EXPECT_EQ(read_fh(handle_r, static_cast<off_t>(kOrigSize), 4096), zeros4k)
        << "post-flush hole must read as zeros";

    r = fs_->release(nodeid, get_file_from_handle(handle_r));
    ASSERT_EQ(r, 0);
  }



  // Read-while-write served by OssDirectReader (prefetch disabled, so
  // create_oss_reader() yields a DirectReader instead of an OssCachedReader).
  // Exercises the random-write per-chunk routing on the DIRECT read path:
  //   DIRTY chunk -> staging, CLEAN chunk -> direct OSS, hole -> zeros,
  // plus the non-dirty fall-through where DirectReader reads straight from OSS.
void Ossfs2RandomWriteTest::verify_direct_reader_read_while_write() {
    const uint64_t CS = fs_->options_.random_write_chunk_size;

    // This test is only meaningful with prefetch disabled; otherwise the read
    // path would be served by OssCachedReader.
    ASSERT_FALSE(fs_->enable_prefetching())
        << "test requires prefetch_concurrency == 0 to force DirectReader";

    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    // ── 8 MiB (== 4 chunks when CS==2MiB) remote object with OLD content. ──
    std::string filename = "rw_direct_read_while_write";
    std::string local_file = test_path_ + filename + ".src";
    const uint64_t kOrigSize = 4 * CS;
    create_random_file(local_file, /*size_MB=*/kOrigSize / (1024 * 1024));
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);

    // Local source is the ground truth for OLD (remote) bytes.
    int src_fd = ::open(local_file.c_str(), O_RDONLY);
    ASSERT_GE(src_fd, 0) << "open src errno=" << errno;
    DEFER(::close(src_fd));
    auto read_src = [&](off_t off, size_t len) {
      std::string s(len, '\0');
      ssize_t g = ::pread(src_fd, s.data(), len, off);
      EXPECT_EQ(g, (ssize_t)len) << "read_src off=" << off;
      return s;
    };
    auto read_fh = [&](void *fh, off_t off, size_t len) {
      std::string s(len, '\0');
      ssize_t g = read_from_handle(fh, s.data(), len, off);
      EXPECT_EQ(g, (ssize_t)len) << "read_fh off=" << off << " len=" << len;
      return s;
    };

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // ── Separate read-only handle (also served by OssDirectReader). ──
    void *handle_r = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDONLY, &handle_r, &unused);
    ASSERT_EQ(r, 0);

    // Before any write the file is clean: DirectReader reads straight from OSS.
    EXPECT_EQ(read_fh(handle_r, 0, 4096), read_src(0, 4096))
        << "pre-write clean read via DirectReader";

    // ── Open write handle; overwrite the LAST 32 KiB of chunk 1 (NEW). ──
    // Partial overwrite -> chunk 1 becomes DIRTY (staged w/ get-on-write).
    const size_t kNewSize = 32 * 1024;
    const off_t kNewOff = static_cast<off_t>(2 * CS - kNewSize);  // end of chk1
    std::string new_bytes = random_string(kNewSize);

    void *handle_w = nullptr;
    r = fs_->open(nodeid, O_RDWR, &handle_w, &unused);
    ASSERT_EQ(r, 0);
    auto w =
        write_to_file_handle(handle_w, new_bytes.data(), kNewSize, kNewOff);
    ASSERT_EQ(w, (ssize_t)kNewSize);

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle_w)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_TRUE(inode->is_dirty);

    // ── Reads while dirty, through the read-only DirectReader handle. ──
    // (a) DIRTY: the overwritten bytes -> NEW (from staging).
    EXPECT_EQ(read_fh(handle_r, kNewOff, kNewSize), new_bytes)
        << "dirty read (staging)";
    // (b) DIRTY, non-overwritten part of chunk 1 -> OLD (staged get-on-write).
    EXPECT_EQ(read_fh(handle_r, CS, 4096), read_src(CS, 4096))
        << "dirty chunk untouched remainder";
    // (c) CLEAN chunk 0, never written -> OLD (direct OSS).
    EXPECT_EQ(read_fh(handle_r, 0, 4096), read_src(0, 4096))
        << "clean read (direct OSS)";
    // (d) Span crossing chunk1(DIRTY)->chunk2(CLEAN): NEW || OLD(chunk2 head).
    EXPECT_EQ(read_fh(handle_r, kNewOff, 2 * kNewSize),
              new_bytes + read_src(2 * CS, kNewSize))
        << "mixed dirty+clean span";
    // (e) The writer's own O_RDWR handle reads its staged data too.
    EXPECT_EQ(read_fh(handle_w, kNewOff, kNewSize), new_bytes)
        << "self read via write handle";

    // ── Sparse extension: write past EOF, opening a hole [kOrigSize, extOff).
    const size_t kExtSize = 16 * 1024;
    const off_t kExtOff = static_cast<off_t>(kOrigSize + 512 * 1024);
    std::string ext_bytes = random_string(kExtSize);
    w = write_to_file_handle(handle_w, ext_bytes.data(), kExtSize, kExtOff);
    ASSERT_EQ(w, (ssize_t)kExtSize);

    const std::string zeros4k(4096, '\0');
    // (f) Hole inside the freshly-extended (DIRTY) chunk -> zeros.
    EXPECT_EQ(read_fh(handle_r, static_cast<off_t>(kOrigSize), 4096), zeros4k)
        << "hole read -> zeros";
    // (g) The extended payload -> NEW2.
    EXPECT_EQ(read_fh(handle_r, kExtOff, kExtSize), ext_bytes) << "ext read";
    // (h) At/after EOF -> 0 bytes.
    {
      char c = 0;
      ssize_t g = read_from_handle(handle_r, &c, 1,
                                   static_cast<off_t>(kExtOff) + kExtSize);
      EXPECT_EQ(g, 0) << "read at EOF must return 0";
    }

    // ── Flush + tear down the window. ──
    r = fs_->release(nodeid, get_file_from_handle(handle_w));
    ASSERT_EQ(r, 0);
    ASSERT_EQ(inode->rw_ctx, nullptr);
    ASSERT_FALSE(inode->is_dirty);

    // ── Post-flush: the same reads now fall through to direct OSS reads. ──
    EXPECT_EQ(read_fh(handle_r, kNewOff, kNewSize), new_bytes)
        << "post-flush overwritten region";
    EXPECT_EQ(read_fh(handle_r, 0, 4096), read_src(0, 4096))
        << "post-flush clean region";
    EXPECT_EQ(read_fh(handle_r, kExtOff, kExtSize), ext_bytes)
        << "post-flush extended payload";
    EXPECT_EQ(read_fh(handle_r, static_cast<off_t>(kOrigSize), 4096), zeros4k)
        << "post-flush hole must read as zeros";

    r = fs_->release(nodeid, get_file_from_handle(handle_r));
    ASSERT_EQ(r, 0);
  }



  // Hole zero-fill from the CLEAN branch, not the staging sparse path.
void Ossfs2RandomWriteTest::verify_read_hole_in_clean_chunk_beyond_remote_size() {
    const uint64_t CS = fs_->options_.random_write_chunk_size;

    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_read_hole_clean_beyond";
    std::string local_file = test_path_ + filename + ".src";
    const uint64_t kOrigSize = 2 * CS;
    create_random_file(local_file, /*size_MB=*/kOrigSize / (1024 * 1024));
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));
    auto read_src = [&](off_t off, size_t len) {
      std::string s(len, '\0');
      ssize_t g = ::pread(local_fd, s.data(), len, off);
      EXPECT_EQ(g, (ssize_t)len) << "read_src off=" << off;
      return s;
    };
    auto read_fh = [&](void *fh, off_t off, size_t len) {
      std::string s(len, '\0');
      ssize_t g = read_from_handle(fh, s.data(), len, off);
      EXPECT_EQ(g, (ssize_t)len) << "read_fh off=" << off << " len=" << len;
      return s;
    };

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    const size_t kPayloadSize = 4 * 1024;
    const off_t kPayloadOff = static_cast<off_t>(kOrigSize + 2 * CS + 4096);
    std::string payload = random_string(kPayloadSize);
    auto w = pwrite_mirror(handle, local_fd, payload.data(), kPayloadSize,
                           kPayloadOff);
    ASSERT_EQ(w, (ssize_t)kPayloadSize);

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_TRUE(inode->is_dirty);

    const std::string zeros4k(4096, '\0');
    EXPECT_EQ(read_fh(handle, static_cast<off_t>(kOrigSize) + 4096, 4096),
              zeros4k)
        << "hole in clean chunk beyond remote_size must be zero-filled";
    EXPECT_EQ(read_fh(handle, static_cast<off_t>(kOrigSize + CS), CS + 8192),
              std::string(CS + 4096, '\0') + payload)
        << "span across clean hole chunks into dirty chunk";
    // Remote-backed region stays intact during the dirty window.
    EXPECT_EQ(read_fh(handle, 0, 4096), read_src(0, 4096)) << "clean head";

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // CLEAN chunk straddling remote_size: OSS-backed head, zero-filled tail.
void Ossfs2RandomWriteTest::verify_read_hole_in_clean_chunk_straddling_remote_size() {
    const uint64_t CS = fs_->options_.random_write_chunk_size;

    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    // Unaligned remote size so chunk 0 straddles remote_size.
    std::string filename = "rw_read_hole_straddle";
    std::string local_file = test_path_ + filename + ".src";
    const size_t kRemoteSize = 1536 * 1024;
    ASSERT_LT(kRemoteSize, CS);
    {
      ::unlink(local_file.c_str());
      int fd = ::open(local_file.c_str(), O_RDWR | O_CREAT, 0600);
      ASSERT_GE(fd, 0);
      std::string buf = random_string(kRemoteSize);
      ssize_t w = ::pwrite(fd, buf.data(), kRemoteSize, 0);
      ASSERT_EQ(w, (ssize_t)kRemoteSize);
      ::close(fd);
    }
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));
    auto read_src = [&](off_t off, size_t len) {
      std::string s(len, '\0');
      ssize_t g = ::pread(local_fd, s.data(), len, off);
      EXPECT_EQ(g, (ssize_t)len) << "read_src off=" << off;
      return s;
    };
    auto read_fh = [&](void *fh, off_t off, size_t len) {
      std::string s(len, '\0');
      ssize_t g = read_from_handle(fh, s.data(), len, off);
      EXPECT_EQ(g, (ssize_t)len) << "read_fh off=" << off << " len=" << len;
      return s;
    };

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    // Dirty only chunk 1 so chunk 0 stays CLEAN and straddling.
    const size_t kPatchSize = 4 * 1024;
    const off_t kPatchOff = static_cast<off_t>(CS + 4096);
    std::string patch = random_string(kPatchSize);
    auto w =
        pwrite_mirror(handle, local_fd, patch.data(), kPatchSize, kPatchOff);
    ASSERT_EQ(w, (ssize_t)kPatchSize);

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_TRUE(inode->is_dirty);

    const std::string zeros4k(4096, '\0');
    const off_t kRemoteEnd = static_cast<off_t>(kRemoteSize);
    EXPECT_EQ(read_fh(handle, kRemoteEnd, 4096), zeros4k)
        << "tail past remote_size must be zero-filled";
    EXPECT_EQ(read_fh(handle, kRemoteEnd - 4096, 8192),
              read_src(kRemoteEnd - 4096, 4096) + zeros4k)
        << "mixed OSS + zero-fill read across the remote boundary";
    EXPECT_EQ(read_fh(handle, kPatchOff, kPatchSize), patch)
        << "dirty payload from staging";

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // setattr(SIZE) resize on an OPEN file.
void Ossfs2RandomWriteTest::verify_truncate_resize_open() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_trunc_resize";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 8);  // 8 MiB
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    auto set_size = [&](off_t new_size) {
      struct stat sz = {};
      sz.st_size = new_size;
      ASSERT_EQ(fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE), 0);
      truncate_mirror(local_fd, new_size);
    };

    // Shrink to an unaligned size, then grow past it (hole must be zeros).
    set_size(3 * 1024 * 1024 + 777);
    set_size(6 * 1024 * 1024 + 13);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // truncate(path) on a NOT-open file.
void Ossfs2RandomWriteTest::verify_truncate_standalone() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_trunc_standalone";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 4);  // 4 MiB
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    auto set_size = [&](off_t new_size) {
      struct stat sz = {};
      sz.st_size = new_size;
      ASSERT_EQ(fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE), 0);
      truncate_mirror(local_fd, new_size);
    };

    // Shrink then grow, never opening the file; each setattr flushes remotely.
    set_size(1000 * 1024);  // shrink
    assert_remote_matches_local(filename, local_fd);

    set_size(3 * 1024 * 1024);  // grow with a hole
    assert_remote_matches_local(filename, local_fd);
  }



  // Shrink into the middle of the file, then pwrite past the new EOF. The
  // gap [new_size, write_off) must read back as zeros, NOT the stale remote
  // bytes that used to live there -- this exercises the remote_size cap.
void Ossfs2RandomWriteTest::verify_truncate_shrink_then_rewrite_hole() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_trunc_rewrite_hole";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 6);  // 6 MiB
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    // Shrink to 2 MiB, dropping remote bytes [2 MiB, 6 MiB).
    const off_t kNewSize = 2 * 1024 * 1024;
    struct stat sz = {};
    sz.st_size = kNewSize;
    r = fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE);
    ASSERT_EQ(r, 0);
    truncate_mirror(local_fd, kNewSize);

    // Write past a hole: [3 MiB, 3 MiB + 4 KiB). Region [2 MiB, 3 MiB) is a
    // hole that must be zeros, not the old remote content.
    const off_t kWriteOff = 3 * 1024 * 1024;
    const size_t kWriteSize = 4 * 1024;
    std::string data = random_string(kWriteSize);
    auto w =
        pwrite_mirror(handle, local_fd, data.data(), kWriteSize, kWriteOff);
    ASSERT_EQ(w, (ssize_t)kWriteSize);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Truncate-to-0 on an OPEN, dirty file must reset the shared staging without
  // returning EBUSY (the non-random-write path would reject this).
void Ossfs2RandomWriteTest::verify_truncate_to_zero_open_dirty() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_trunc_zero";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    const size_t kSize = 512 * 1024;
    std::string data = random_string(kSize);
    auto w = pwrite_mirror(handle, local_fd, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);

    struct stat sz = {};
    sz.st_size = 0;
    r = fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE);
    ASSERT_EQ(r, 0);
    truncate_mirror(local_fd, 0);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Regression: setattr(SIZE) on a file opened O_RDWR but not yet written used
  // to mark the inode dirty via a transient (non-handle) writer, so the next
  // read was mis-routed through the random-write dirty path.
void Ossfs2RandomWriteTest::verify_truncate_open_clean_then_read() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_trunc_open_clean_read";
    std::string local_file = test_path_ + filename + ".src";
    const size_t kOrigSize = 4 * 1024 * 1024;  // 4 MiB remote object
    create_random_file(local_file, kOrigSize / (1024 * 1024));
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    int src_fd = ::open(local_file.c_str(), O_RDONLY);
    ASSERT_GE(src_fd, 0) << "open src errno=" << errno;
    DEFER(::close(src_fd));
    auto read_src = [&](off_t off, size_t len) {
      std::string s(len, '\0');
      ssize_t g = ::pread(src_fd, s.data(), len, off);
      EXPECT_EQ(g, (ssize_t)len) << "read_src off=" << off;
      return s;
    };
    auto read_fh = [&](void *fh, off_t off, size_t len) {
      std::string s(len, '\0');
      ssize_t g = read_from_handle(fh, s.data(), len, off);
      EXPECT_EQ(g, (ssize_t)len) << "read_fh off=" << off << " len=" << len;
      return s;
    };

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // Open O_RDWR but do NOT write: rw_ctx exists, inode is clean.
    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_FALSE(inode->is_dirty);

    // Grow via setattr on the open-but-clean file. The fix flushes
    // synchronously so the inode returns to CLEAN -- reads then use the
    // normal (non-dirty) OSS path.
    const off_t kGrownSize = 6 * 1024 * 1024;  // adds a 2 MiB zero-filled hole
    {
      struct stat sz = {};
      sz.st_size = kGrownSize;
      ASSERT_EQ(fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE), 0);
    }
    truncate_mirror(local_fd, kGrownSize);

    // The open handle is retained, but the inode is clean again (flushed).
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_FALSE(inode->is_dirty);

    // Reads must NOT abort and must be correct: original bytes preserved, the
    // grown region reads back as zeros.
    const std::string zeros4k(4096, '\0');
    EXPECT_EQ(read_fh(handle, 0, 4096), read_src(0, 4096))
        << "original head after grow";
    EXPECT_EQ(read_fh(handle, static_cast<off_t>(kOrigSize) - 4096, 4096),
              read_src(static_cast<off_t>(kOrigSize) - 4096, 4096))
        << "original tail after grow";
    EXPECT_EQ(read_fh(handle, static_cast<off_t>(kOrigSize), 4096), zeros4k)
        << "grown hole must read as zeros";

    // Shrink to an unaligned size; still clean, reads stay correct.
    const off_t kShrunkSize = 1 * 1024 * 1024 + 777;
    {
      struct stat sz = {};
      sz.st_size = kShrunkSize;
      ASSERT_EQ(fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE), 0);
    }
    truncate_mirror(local_fd, kShrunkSize);
    ASSERT_FALSE(inode->is_dirty);
    EXPECT_EQ(read_fh(handle, 0, 4096), read_src(0, 4096))
        << "head after shrink";

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Companion to the read case: after setattr(SIZE) on an open-but-clean file
  // flushes synchronously and clears the shared rw_ctx, the SAME handle must
  // stay usable for writes -- re-dirtying the ctx, writing
  // both inside the original range and into the grown hole, and flushing
  // correctly on release. Guards against the eager flush corrupting the shared
  // ctx (stale chunks / remote_size) while a write handle is still open.
void Ossfs2RandomWriteTest::verify_truncate_open_clean_then_write() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_trunc_open_clean_write";
    std::string local_file = test_path_ + filename + ".src";
    const size_t kOrigSize = 4 * 1024 * 1024;  // 4 MiB remote object
    create_random_file(local_file, kOrigSize / (1024 * 1024));
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // Open O_RDWR but do NOT write: rw_ctx exists, inode is clean.
    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_FALSE(inode->is_dirty);

    // Grow via setattr -> synchronous flush -> inode clean, rw_ctx retained.
    const off_t kGrownSize = 6 * 1024 * 1024;  // adds a 2 MiB zero-filled hole
    {
      struct stat sz = {};
      sz.st_size = kGrownSize;
      ASSERT_EQ(fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE), 0);
    }
    truncate_mirror(local_fd, kGrownSize);
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_FALSE(inode->is_dirty);

    // The handle must still be writable. Write inside the original range...
    const size_t kPatch = 64 * 1024;
    std::string patch = random_string(kPatch);
    auto w =
        pwrite_mirror(handle, local_fd, patch.data(), kPatch, 1 * 1024 * 1024);
    ASSERT_EQ(w, (ssize_t)kPatch);
    // ...and into the grown hole [kOrigSize, kGrownSize) (rest stays zeros).
    std::string patch2 = random_string(kPatch);
    w = pwrite_mirror(handle, local_fd, patch2.data(), kPatch,
                      static_cast<off_t>(kOrigSize) + 512 * 1024);
    ASSERT_EQ(w, (ssize_t)kPatch);

    // Writing re-dirtied the inode.
    ASSERT_TRUE(inode->is_dirty);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    ASSERT_EQ(inode->rw_ctx, nullptr);
    ASSERT_FALSE(inode->is_dirty);
    assert_remote_matches_local(filename, local_fd);
  }



  // Regression for the truncate crash: setattr(SIZE) on an open-but-clean
  // file runs a sync flush through a transient writer; if that flush fails
  // the inode is left dirty with no handle owning the dirtiness. Reads must
  // not abort (they route through rw_ctx/staging), must serve the truncated
  // view, and a later release must flush the truncation.
void Ossfs2RandomWriteTest::verify_truncate_open_clean_flush_failure_no_crash() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_trunc_open_clean_flush_fail";
    std::string local_file = test_path_ + filename + ".src";
    const size_t kOrigSize = 4 * 1024 * 1024;  // 4 MiB remote object
    create_random_file(local_file, kOrigSize / (1024 * 1024));
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    int src_fd = ::open(local_file.c_str(), O_RDONLY);
    ASSERT_GE(src_fd, 0) << "open src errno=" << errno;
    DEFER(::close(src_fd));
    auto read_src = [&](off_t off, size_t len) {
      std::string s(len, '\0');
      ssize_t g = ::pread(src_fd, s.data(), len, off);
      EXPECT_EQ(g, (ssize_t)len) << "read_src off=" << off;
      return s;
    };
    auto read_fh = [&](void *fh, off_t off, size_t len) {
      std::string s(len, '\0');
      ssize_t g = read_from_handle(fh, s.data(), len, off);
      EXPECT_EQ(g, (ssize_t)len) << "read_fh off=" << off << " len=" << len;
      return s;
    };

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // Open O_RDWR but do NOT write: rw_ctx exists and the inode is clean.
    // This is the input state the transient-writer truncate assumes.
    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_FALSE(inode->is_dirty);

    // Shrink via setattr with OSS broken: the transient writer marks the
    // inode dirty, then its sync flush fails.
    const off_t kShrunkSize = 3 * 1024 * 1024;
    g_fault_injector->set_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);
    {
      struct stat sz = {};
      sz.st_size = kShrunkSize;
      ASSERT_NE(fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE), 0)
          << "setattr must propagate the flush failure";
    }
    g_fault_injector->clear_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);

    // The failed flush leaves the inode dirty with no handle owning the
    // dirtiness (random mode carries it all in rw_ctx) -- exactly the state
    // that used to abort the next read.
    ASSERT_TRUE(inode->is_dirty);
    ASSERT_NE(inode->rw_ctx, nullptr);

    // The truncation was not persisted remotely.
    auto meta = get_file_meta(filename, FLAGS_oss_bucket_prefix);
    ASSERT_EQ(std::to_string(kOrigSize), meta["Content-Length"]);

    // Reads must NOT abort and must serve the truncated local view: the kept
    // prefix matches the original bytes and EOF sits at the new size.
    truncate_mirror(local_fd, kShrunkSize);
    EXPECT_EQ(read_fh(handle, 0, 4096), read_src(0, 4096))
        << "head after failed shrink";
    EXPECT_EQ(read_fh(handle, kShrunkSize - 4096, 4096),
              read_src(kShrunkSize - 4096, 4096))
        << "tail at the new size after failed shrink";
    {
      char over = 0;
      ssize_t g = read_from_handle(handle, &over, 1, kShrunkSize);
      EXPECT_EQ(g, 0) << "read past the truncated size must hit EOF";
    }

    // The residual dirty state is still flushable: release re-uploads the
    // truncated object successfully.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    ASSERT_EQ(inode->rw_ctx, nullptr);
    ASSERT_FALSE(inode->is_dirty);
    assert_remote_matches_local(filename, local_fd);
  }



  // flush() releases the local staging blocks once the data is durable in OSS.
  // Repeatedly flush a multi-chunk file, then overwrite already-flushed
  // regions: each flush must empty staging (on-disk blocks and global usage
  // both zero), and every read afterwards must stay byte-for-byte consistent
  // with a local mirror. Sub-chunk overwrites into flushed regions force
  // GET-on-write to refill the freshly-emptied staging from OSS, exercising the
  // round-trip.
void Ossfs2RandomWriteTest::verify_flush_releases_staging_and_stays_consistent() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_flush_release_consistency";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    const uint64_t CS = fs_->options_.random_write_chunk_size;
    ASSERT_EQ(CS, 2u * 1024 * 1024) << "test assumes default 2MiB chunk";
    const size_t kFileSize = 5 * 1024 * 1024 + 512 * 1024;  // spans 3+ chunks

    // Verify the whole file through a FRESH read handle (not the write handle,
    // whose reader caches remote_size from open time). Reads may return
    // partially, so loop over 256 KiB slices and compare each to the mirror.
    // A fresh handle reflects the current inode state: clean chunks stream from
    // OSS, dirty chunks (refilled by GET-on-write) stream from staging.
    // TODO: also verify correctness by reading back through the write handle
    // itself (write -> fsync -> read on the same handle), once the reader's
    // stale remote_size after in-place flush is fixed.
    auto read_all_and_compare = [&](const char *phase) {
      void *rh = nullptr;
      bool unused = false;
      ASSERT_EQ(fs_->open(nodeid, O_RDONLY, &rh, &unused), 0)
          << phase << ": open read handle";
      DEFER(fs_->release(nodeid, get_file_from_handle(rh)));

      const size_t kSlice = 256 * 1024;
      std::string got(kSlice, '\0');
      std::string want(kSlice, '\0');
      for (size_t off = 0; off < kFileSize;) {
        size_t len = std::min(kSlice, kFileSize - off);
        ssize_t n = read_from_handle(rh, &got[0], len, static_cast<off_t>(off));
        ASSERT_GT(n, 0) << phase << ": read at " << off << " returned " << n;
        ssize_t m = ::pread(local_fd, &want[0], n, static_cast<off_t>(off));
        ASSERT_EQ(m, n) << phase << ": mirror short read at " << off;
        ASSERT_EQ(0, memcmp(got.data(), want.data(), n))
            << phase << ": data mismatch at " << off;
        off += n;
      }
    };

    // Initial full population in 256 KiB slices (tail is chunk-unaligned).
    {
      const size_t kSlice = 256 * 1024;
      std::string data = random_string(kFileSize);
      for (size_t off = 0; off < kFileSize; off += kSlice) {
        size_t len = std::min(kSlice, kFileSize - off);
        auto w = pwrite_mirror(handle, local_fd, data.data() + off, len,
                               static_cast<off_t>(off));
        ASSERT_EQ(w, (ssize_t)len);
      }
    }

    for (int round = 0; round < 5; ++round) {
      r = fsync_file_handle(handle, /*datasync=*/true);
      ASSERT_EQ(r, 0) << "round " << round << ": fsync failed";

      EXPECT_EQ(staging_fd_disk_bytes(handle), 0u)
          << "round " << round << ": staging not released after flush";
      EXPECT_EQ(staging_disk_usage(), 0u)
          << "round " << round << ": global staging usage nonzero after flush";

      assert_remote_matches_local(filename, local_fd);
      read_all_and_compare("post-flush");

      // Sub-chunk overwrites into already-flushed regions force GET-on-write
      // to re-fetch the chunk from OSS into the freshly-emptied staging.
      const size_t kPatch = 100 * 1024;  // sub-chunk, unaligned
      for (int p = 0; p < 3; ++p) {
        // 640KiB stride lands each patch in a different chunk; the +12345
        // offset keeps every write chunk-unaligned. Wrap to 0 near EOF.
        off_t off = static_cast<off_t>((round + p) * 640 * 1024 + 12345);
        if (off + static_cast<off_t>(kPatch) > static_cast<off_t>(kFileSize)) {
          off = 0;
        }
        std::string patch = random_string(kPatch);
        auto w = pwrite_mirror(handle, local_fd, patch.data(), kPatch, off);
        ASSERT_EQ(w, (ssize_t)kPatch);
      }

      EXPECT_GT(staging_fd_disk_bytes(handle), 0u)
          << "round " << round << ": staging empty after overwrite";
      read_all_and_compare("mid-cycle");
    }

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Non-last writer closes with flush failure: the inode must stay dirty for
  // retry via the remaining handle.
void Ossfs2RandomWriteTest::verify_flush_failure_multi_writer_keeps_dirty_for_retry() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_multi_writer_flush_fail";
    uint64_t nodeid = 0;
    void *handle_a = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle_a);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    r = fsync_file_handle(handle_a, /*datasync=*/true);
    ASSERT_EQ(r, 0);

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle_a)->get_inode());
    ASSERT_NE(inode, nullptr);

    const size_t kSizeA = 128 * 1024;
    std::string data_a = random_string(kSizeA);
    auto wa = pwrite_mirror(handle_a, local_fd, data_a.data(), kSizeA, 0);
    ASSERT_EQ(wa, (ssize_t)kSizeA);
    ASSERT_TRUE(inode->is_dirty);

    void *handle_b = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle_b, &unused);
    ASSERT_EQ(r, 0);
    ASSERT_EQ(inode->rw_ctx->ref_count, 2);

    g_fault_injector->set_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);

    r = fs_->release(nodeid, get_file_from_handle(handle_a));
    ASSERT_NE(r, 0);

    g_fault_injector->clear_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);

    ASSERT_TRUE(inode->is_dirty) << "inode must stay dirty for retry";
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_EQ(inode->rw_ctx->ref_count, 1);

    // The remaining handle retries the flush on release.
    const size_t kSizeB = 64 * 1024;
    std::string data_b = random_string(kSizeB);
    auto wb = pwrite_mirror(handle_b, local_fd, data_b.data(), kSizeB,
                            static_cast<off_t>(kSizeA));
    ASSERT_EQ(wb, (ssize_t)kSizeB);

    r = fs_->release(nodeid, get_file_from_handle(handle_b));
    ASSERT_EQ(r, 0);
    ASSERT_EQ(inode->rw_ctx, nullptr);
    ASSERT_FALSE(inode->is_dirty);

    assert_remote_matches_local(filename, local_fd);
  }



  // Rename on a dirty random-write file: dirty_fh is never set in random
  // mode, so rename must flush staged data via a transient writer.
void Ossfs2RandomWriteTest::verify_rename_flushes_via_transient_writer() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_rename_transient_flush";
    uint64_t nodeid = 0;
    void *handle_a = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle_a);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    r = fsync_file_handle(handle_a, /*datasync=*/true);
    ASSERT_EQ(r, 0);

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle_a)->get_inode());

    const size_t kSize = 128 * 1024;
    std::string data = random_string(kSize);
    auto w = pwrite_mirror(handle_a, local_fd, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);
    ASSERT_TRUE(inode->is_dirty);

    void *handle_b = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle_b, &unused);
    ASSERT_EQ(r, 0);

    g_fault_injector->set_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);

    r = fs_->release(nodeid, get_file_from_handle(handle_a));
    ASSERT_NE(r, 0);

    g_fault_injector->clear_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);

    ASSERT_TRUE(inode->is_dirty);
    ASSERT_NE(inode->rw_ctx, nullptr);

    std::string new_filename = "rw_rename_transient_flush_new";
    r = fs_->rename(parent, filename.c_str(), parent, new_filename.c_str(), 0);
    ASSERT_EQ(r, 0) << "rename must flush via transient writer";
    ASSERT_FALSE(inode->is_dirty);

    r = fs_->release(nodeid, get_file_from_handle(handle_b));
    ASSERT_EQ(r, 0);
    ASSERT_EQ(inode->rw_ctx, nullptr);

    auto meta = get_file_meta(new_filename, FLAGS_oss_bucket_prefix);
    ASSERT_EQ(std::to_string(kSize), meta["Content-Length"]);
    uint64_t expected_crc = cal_crc64(0, (void *)data.data(), kSize);
    ASSERT_EQ(std::to_string(expected_crc), meta["X-Oss-Hash-Crc64ecma"]);
  }



  // A wholly-failed first pwrite must roll the inode back to clean; otherwise
  // is_dirty stays set and subsequent reads are mis-routed through the
  // random-write dirty path.
void Ossfs2RandomWriteTest::verify_failed_first_write_rolls_back_clean() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    const uint64_t CS = fs_->options_.random_write_chunk_size;
    ASSERT_EQ(CS % 1024, 0u);

    std::string filename = "rw_failed_first_write";
    std::string local_file = test_path_ + filename + ".src";
    // Two full chunks: a CS write at 0 wholly covers chunk 0 (no GET-on-write).
    create_random_file(local_file, /*size_MB=*/0, /*offset=*/(2 * CS) / 1024);
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_FALSE(inode->is_dirty);

    // Fail the first staging write (the user-data pwrite of chunk 0).
    g_fault_injector->set_injection(
        FaultInjectionId::FI_Pwrite_Staging_Fail,
        FaultInjection(/*run_count=*/1, /*skip_count=*/0));
    std::string data = random_string(CS);
    ssize_t w = write_to_file_handle(handle, data.data(), CS, 0);
    g_fault_injector->clear_injection(FaultInjectionId::FI_Pwrite_Staging_Fail);
    ASSERT_LT(w, 0) << "injected staging write must fail with an error code";

    // Nothing persisted, so the inode must roll back to clean (pre-fix: stuck
    // dirty with an empty chunk map).
    ASSERT_FALSE(inode->is_dirty);
    ASSERT_EQ(inode->rw_ctx->chunks.dirty_chunk_count(), 0u);

    // Read a CLEAN region; pre-fix this was mis-routed through the
    // random-write dirty path.
    const size_t kRead = 64 * 1024;
    std::string got(kRead, '\0');
    ssize_t rd = read_from_handle(handle, got.data(), kRead, 0);
    ASSERT_EQ(rd, (ssize_t)kRead);
    std::string want(kRead, '\0');
    ssize_t mr = ::pread(local_fd, want.data(), kRead, 0);
    ASSERT_EQ(mr, (ssize_t)kRead);
    ASSERT_EQ(got, want) << "read must return original remote data";

    // No dirty state means release re-uploads nothing; remote stays original.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    ASSERT_FALSE(inode->is_dirty);
    assert_remote_matches_local(filename, local_fd);
  }



  // After flush (mark_clean), cache must be dropped so that a read handle with
  // stale cached data fetches fresh data from OSS instead of serving old cache.
void Ossfs2RandomWriteTest::verify_cache_dropped_on_mark_clean() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    // Upload 4 MiB file with known OLD content.
    std::string filename = "rw_cache_drop_mark_clean";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, /*size_MB=*/4);
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);

    int local_fd = ::open(local_file.c_str(), O_RDWR);
    ASSERT_GE(local_fd, 0);
    DEFER(::close(local_fd));

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    const off_t kTargetOff = 1024 * 1024;  // 1 MiB offset
    const size_t kPatchSize = 64 * 1024;   // 64 KiB
    std::string old_bytes(kPatchSize, '\0');
    std::string got(kPatchSize, '\0');

    // Step 1: open read handle, warm cache at target with OLD data.
    void *handle_r = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDONLY, &handle_r, &unused);
    ASSERT_EQ(r, 0);

    ssize_t n =
        read_from_handle(handle_r, old_bytes.data(), kPatchSize, kTargetOff);
    ASSERT_EQ(n, (ssize_t)kPatchSize) << "warm-up read failed";

    // Step 2: open write handle, overwrite target with NEW data.
    std::string new_bytes = random_string(kPatchSize);
    ASSERT_NE(new_bytes, old_bytes);

    // Mirror write to local file.
    ssize_t w = ::pwrite(local_fd, new_bytes.data(), kPatchSize, kTargetOff);
    ASSERT_EQ(w, (ssize_t)kPatchSize);

    void *handle_w = nullptr;
    r = fs_->open(nodeid, O_RDWR, &handle_w, &unused);
    ASSERT_EQ(r, 0);

    w = write_to_file_handle(handle_w, new_bytes.data(), kPatchSize,
                             kTargetOff);
    ASSERT_EQ(w, (ssize_t)kPatchSize);

    // Step 3: release write handle -> flush -> mark_clean -> cache drop.
    r = fs_->release(nodeid, get_file_from_handle(handle_w));
    ASSERT_EQ(r, 0);

    FileInode *inode =
        static_cast<FileInode *>(get_file_from_handle(handle_r)->get_inode());
    ASSERT_FALSE(inode->is_dirty) << "inode should be clean after flush";
    EXPECT_FALSE(inode->etag.empty()) << "etag should be updated after flush";

    // Step 4: read on read handle. Without cache drop in mark_clean, this
    // would return the stale cached OLD data. With the fix, it must fetch
    // fresh NEW data from OSS.
    got.assign(kPatchSize, '\0');
    n = read_from_handle(handle_r, got.data(), kPatchSize, kTargetOff);
    ASSERT_EQ(n, (ssize_t)kPatchSize) << "post-flush read failed";
    EXPECT_EQ(got, new_bytes) << "post-flush read returned stale cached data; "
                                 "mark_clean() cache drop did not work";

    r = fs_->release(nodeid, get_file_from_handle(handle_r));
    ASSERT_EQ(r, 0);
  }



  // Reopen-path counterpart of verify_cache_dropped_on_mark_clean: flush
  // backfills the etag so the next open keeps the page cache; a reader
  // opened before the write still fetches fresh data via its etag check.
void Ossfs2RandomWriteTest::verify_page_cache_retained_after_random_write() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_cache_retain";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, /*size_MB=*/1);
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool keep_cache = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &keep_cache);
    ASSERT_EQ(r, 0);

    // Small overwrite staying on the flush_no_multipart (put_object) path.
    const size_t kPatchSize = 64 * 1024;
    std::string new_bytes = random_string(kPatchSize);
    ssize_t w = write_to_file_handle(handle, new_bytes.data(), kPatchSize, 0);
    ASSERT_EQ(w, (ssize_t)kPatchSize);

    // Flush backfills the etag; the write handle must still read fresh data.
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);

    // clang-format off
    auto *inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    // clang-format on
    ASSERT_FALSE(inode->is_dirty);
    ASSERT_FALSE(inode->etag.empty()) << "flush must backfill the etag";
    ASSERT_FALSE(inode->invalidate_data_cache)
        << "backfilled etag must keep the page cache on mark_clean";

    std::string got(kPatchSize, '\0');
    ssize_t n = read_from_handle(handle, got.data(), kPatchSize, 0);
    ASSERT_EQ(n, (ssize_t)kPatchSize);
    EXPECT_EQ(got, new_bytes) << "post-flush read returned stale data";

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);

    // Reopen: remote etag equals the backfilled one -> keep the page cache.
    handle = nullptr;
    keep_cache = false;
    r = fs_->open(nodeid, O_RDONLY, &handle, &keep_cache);
    ASSERT_EQ(r, 0);
    EXPECT_TRUE(keep_cache)
        << "reopen after random write flush must keep page cache";
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
  }



  // Random writes with the DISK data cache enabled: overwriting a cached
  // file must never serve stale cached bytes (dirty reads and post-flush
  // reads), and a freshly random-written file must read back identically on
  // cold and warm passes.
void Ossfs2RandomWriteTest::verify_disk_cache_interaction_with_random_write() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);
    bool unused = false;

    // ---- Part A: random-overwrite a CACHED remote file ----
    const size_t kFileSize = 8 * 1024 * 1024;
    std::string filename = "rw_dcache_overwrite";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 8);
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    ASSERT_GE(local_fd, 0);
    DEFER(::close(local_fd));

    auto mirror_read = [&](std::string &buf) {
      buf.assign(kFileSize, '\0');
      ASSERT_EQ(::pread(local_fd, buf.data(), kFileSize, 0),
                (ssize_t)kFileSize);
    };

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // Warm the disk cache with the original content, twice (miss + hit).
    for (int pass = 0; pass < 2; pass++) {
      void *rh = nullptr;
      r = fs_->open(nodeid, O_RDONLY, &rh, &unused);
      ASSERT_EQ(r, 0);
      std::string buf, mirror;
      buf.assign(kFileSize, '\0');
      ssize_t n = read_from_handle(rh, buf.data(), kFileSize, 0);
      fs_->release(nodeid, get_file_from_handle(rh));
      ASSERT_EQ(n, (ssize_t)kFileSize);
      mirror_read(mirror);
      ASSERT_EQ(buf, mirror) << "cached read pass " << pass << " mismatch";
    }

    // Random-overwrite through a write handle, mirroring to the local file.
    void *wh = nullptr;
    r = fs_->open(nodeid, O_RDWR, &wh, &unused);
    ASSERT_EQ(r, 0);
    for (int p = 0; p < 3; p++) {
      off_t off = (off_t)(p * 2 * 1024 * 1024 + 123 * 1024);
      size_t len = 256 * 1024;
      std::string patch = random_string(len);
      auto w = write_to_file_handle(wh, patch.data(), len, off);
      ASSERT_EQ(w, (ssize_t)len);
      ASSERT_EQ(::pwrite(local_fd, patch.data(), len, off), (ssize_t)len);
    }

    // While dirty, reads (same handle and a fresh one) must return the NEW
    // bytes, never the stale cached content.
    {
      std::string buf, mirror;
      buf.assign(kFileSize, '\0');
      ssize_t n = read_from_handle(wh, buf.data(), kFileSize, 0);
      ASSERT_EQ(n, (ssize_t)kFileSize);
      mirror_read(mirror);
      ASSERT_EQ(buf, mirror) << "dirty read served stale cached bytes";
    }
    {
      void *rh = nullptr;
      r = fs_->open(nodeid, O_RDONLY, &rh, &unused);
      ASSERT_EQ(r, 0);
      std::string buf, mirror;
      buf.assign(kFileSize, '\0');
      ssize_t n = read_from_handle(rh, buf.data(), kFileSize, 0);
      fs_->release(nodeid, get_file_from_handle(rh));
      ASSERT_EQ(n, (ssize_t)kFileSize);
      mirror_read(mirror);
      ASSERT_EQ(buf, mirror) << "fresh-handle dirty read served stale cache";
    }

    // Release flushes (mark_clean drops the cache); new opens must read the
    // flushed content on both cold and warm passes.
    r = fs_->release(nodeid, get_file_from_handle(wh));
    ASSERT_EQ(r, 0);
    for (int pass = 0; pass < 2; pass++) {
      void *rh = nullptr;
      r = fs_->open(nodeid, O_RDONLY, &rh, &unused);
      ASSERT_EQ(r, 0);
      std::string buf, mirror;
      buf.assign(kFileSize, '\0');
      ssize_t n = read_from_handle(rh, buf.data(), kFileSize, 0);
      fs_->release(nodeid, get_file_from_handle(rh));
      ASSERT_EQ(n, (ssize_t)kFileSize);
      mirror_read(mirror);
      ASSERT_EQ(buf, mirror) << "post-flush read pass " << pass << " mismatch";
    }

    // ---- Part B: freshly random-written file, cold + warm read-back ----
    const size_t kNewSize = 4 * 1024 * 1024;
    std::string new_name = "rw_dcache_new";
    uint64_t new_nodeid = 0;
    void *new_handle = nullptr;
    r = create_and_flush(parent, new_name.c_str(), CREATE_BASE_FLAGS, 0777, 0,
                         0, 0, &new_nodeid, &st, &new_handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(new_nodeid, 1));
    std::string new_data = random_string(kNewSize);
    auto w = write_to_file_handle(new_handle, new_data.data(), kNewSize, 0);
    ASSERT_EQ(w, (ssize_t)kNewSize);
    r = fs_->release(new_nodeid, get_file_from_handle(new_handle));
    ASSERT_EQ(r, 0);

    for (int pass = 0; pass < 2; pass++) {
      void *rh = nullptr;
      r = fs_->open(new_nodeid, O_RDONLY, &rh, &unused);
      ASSERT_EQ(r, 0);
      std::string buf;
      buf.assign(kNewSize, '\0');
      ssize_t n = read_from_handle(rh, buf.data(), kNewSize, 0);
      fs_->release(new_nodeid, get_file_from_handle(rh));
      ASSERT_EQ(n, (ssize_t)kNewSize);
      ASSERT_EQ(buf, new_data) << "new-file read pass " << pass << " mismatch";
    }

    EXPECT_EQ(staging_disk_usage(), 0u);
  }



  // Concurrent read/write with disk cache + random write both enabled: 16
  // workers create 53 x 50-100 MB files (~4 GB, far beyond the 1 GiB cache
  // quota, so reads keep triggering eviction/refill), verify OSS-side CRCs
  // via ossutil, then re-read every file twice. read_mode in [ONCE, RANDOM,
  // ALL_FILES_PER_WORKER].
void Ossfs2RandomWriteTest::verify_concurrent_rw_with_disk_cache_and_randwrite(
      std::string_view read_mode, const int file_cnt,
      const int parallel_cnt) {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    std::vector<uint64_t> nodeids(file_cnt, 0);
    std::vector<uint64_t> file_crcs(file_cnt, 0);
    std::vector<std::future<void>> tasks;
    srand(time(nullptr));
    for (int i = 0; i < parallel_cnt; i++) {
      auto task = std::async(std::launch::async, [&, i]() {
        INIT_PHOTON();
        for (int j = i; j < file_cnt; j += parallel_cnt) {
          std::string file_name = "testfile_" + std::to_string(j);
          uint64_t file_size = 50 + rand() % 51;  // 50-100 MB
          int file_draft = 1 + rand() % 1023;
          file_crcs[j] = create_file_in_folder(parent, file_name, file_size,
                                               nodeids[j], file_draft);
          ASSERT_TRUE(file_crcs[j] > 0);
          DEFER(fs_->forget(nodeids[j], 1));
        }
      });
      tasks.push_back(std::move(task));
    }
    for (auto &task : tasks) {
      task.wait();
    }
    auto result =
        get_list_objects(get_test_osspath(""), FLAGS_oss_bucket_prefix);
    ASSERT_EQ((size_t)file_cnt, result.size());
    LOG_INFO("written ` files with rand-write + disk cache", file_cnt);
    for (int i = 0; i < file_cnt; i++) {
      std::string file_name = "testfile_" + std::to_string(i);
      auto file_meta = get_file_meta(file_name, FLAGS_oss_bucket_prefix);
      ASSERT_EQ(std::to_string(file_crcs[i]),
                file_meta["X-Oss-Hash-Crc64ecma"]);
    }

    for (int wave = 0; wave < 2; wave++) {
      tasks.clear();
      for (int i = 0; i < parallel_cnt; i++) {
        auto task = std::async(std::launch::async, [&, i]() {
          INIT_PHOTON();
          auto verify_fn = [&](const std::string &file_name, int index) {
            uint64_t crc64 = 0;
            ssize_t r = read_file_in_folder(parent, file_name, &crc64);
            ASSERT_TRUE(r >= 0);
            ASSERT_TRUE(file_crcs[index] == crc64);
          };

          if (read_mode == "ALL_FILES_PER_WORKER" || read_mode == "RANDOM") {
            for (int j = 0; j < file_cnt; j++) {
              int index = j;
              std::string file_name = "testfile_" + std::to_string(j);
              if (read_mode == "RANDOM") {
                index = rand() % file_cnt;
                file_name = "testfile_" + std::to_string(index);
              }

              verify_fn(file_name, index);
            }
          } else {
            // default is ONCE
            for (int j = i; j < file_cnt; j += parallel_cnt) {
              std::string file_name = "testfile_" + std::to_string(j);
              verify_fn(file_name, j);
            }
          }
        });
        tasks.push_back(std::move(task));
      }
      for (auto &task : tasks) {
        task.wait();
      }
    }
    EXPECT_EQ(staging_disk_usage(), 0u);
  }



  // Regression: after a rename, truncate must refresh rw_ctx->upload_path,
  // else its sync flush re-creates the object at the stale pre-rename path.
void Ossfs2RandomWriteTest::verify_truncate_after_rename_uses_new_path() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string src_name = "rw_trunc_rename_src";
    std::string dst_name = "rw_trunc_rename_dst";
    std::string local_file = test_path_ + src_name + ".src";
    create_random_file(local_file, 4);  // 4 MiB
    int rr = upload_file(local_file, parent_path + std::string("/") + src_name,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, src_name.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // Open O_RDWR so rw_ctx holds the src path.
    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);

    // Dirty the file so rename flushes it clean but keeps rw_ctx (and its
    // stale upload_path) alive while the handle stays open.
    const size_t kPatch = 64 * 1024;
    std::string patch = random_string(kPatch);
    auto w = pwrite_mirror(handle, local_fd, patch.data(), kPatch, 0);
    ASSERT_EQ(w, (ssize_t)kPatch);
    ASSERT_TRUE(inode->is_dirty);

    r = fs_->rename(parent, src_name.c_str(), parent, dst_name.c_str(), 0);
    ASSERT_EQ(r, 0);
    ASSERT_FALSE(inode->is_dirty);  // rename flushed the dirty data
    ASSERT_NE(inode->rw_ctx, nullptr);

    // Truncate via setattr; truncate() must propagate the new path to rw_ctx.
    const off_t kNewSize = 2 * 1024 * 1024;
    {
      struct stat sz = {};
      sz.st_size = kNewSize;
      ASSERT_EQ(fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE), 0);
    }
    truncate_mirror(local_fd, kNewSize);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);

    // Renamed object holds the truncated content; nothing left at the old path.
    assert_remote_matches_local(dst_name, local_fd);
    auto src_meta = get_file_meta(src_name, FLAGS_oss_bucket_prefix);
    EXPECT_EQ("", src_meta["Content-Length"])
        << "truncate flushed to the stale pre-rename path";
  }



  // Regression: reopening with O_TRUNC after a rename must refresh
  // upload_path, else the flush uploads to the stale pre-rename path.
void Ossfs2RandomWriteTest::verify_o_trunc_after_rename_uses_new_path() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string src_name = "rw_otrunc_rename_src";
    std::string dst_name = "rw_otrunc_rename_dst";
    std::string local_file = test_path_ + src_name + ".src";
    create_random_file(local_file, 4);  // 4 MiB
    int rr = upload_file(local_file, parent_path + std::string("/") + src_name,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, src_name.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // First handle keeps rw_ctx alive across the rename.
    void *handle_a = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle_a, &unused);
    ASSERT_EQ(r, 0);
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle_a)->get_inode());

    // Dirty the file so rename flushes it clean but keeps rw_ctx (and its
    // stale upload_path) alive while the handle stays open.
    const size_t kPatch = 64 * 1024;
    std::string patch = random_string(kPatch);
    auto w = pwrite_mirror(handle_a, local_fd, patch.data(), kPatch, 0);
    ASSERT_EQ(w, (ssize_t)kPatch);
    r = fs_->rename(parent, src_name.c_str(), parent, dst_name.c_str(), 0);
    ASSERT_EQ(r, 0);
    ASSERT_FALSE(inode->is_dirty);
    ASSERT_NE(inode->rw_ctx, nullptr);

    void *handle_b = nullptr;
    r = fs_->open(nodeid, O_RDWR | O_TRUNC, &handle_b, &unused);
    ASSERT_EQ(r, 0);
    truncate_mirror(local_fd, 0);

    const size_t kSize = 128 * 1024;
    std::string data = random_string(kSize);
    w = pwrite_mirror(handle_b, local_fd, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);

    r = fs_->release(nodeid, get_file_from_handle(handle_b));
    ASSERT_EQ(r, 0);
    r = fs_->release(nodeid, get_file_from_handle(handle_a));
    ASSERT_EQ(r, 0);

    // The renamed object holds the new content; nothing at the old path.
    assert_remote_matches_local(dst_name, local_fd);
    auto src_meta = get_file_meta(src_name, FLAGS_oss_bucket_prefix);
    EXPECT_EQ("", src_meta["Content-Length"])
        << "O_TRUNC flush went to the stale pre-rename path";
  }



  // Regression (close-to-open): while a handle keeps rw_ctx alive, another
  // client rewrites the remote object. Reopening must refresh the stale
  // remote_size snapshot, else GET-on-write treats the grown region as a
  // hole and the flush zeros the remote bytes between the old and the new
  // size.
void Ossfs2RandomWriteTest::verify_close_to_open_refreshes_remote_size() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_cto_remote_size";
    std::string remote_path = parent_path + std::string("/") + filename;

    // v1: 4 MiB remote object.
    std::string local_a = test_path_ + filename + ".a";
    create_random_file(local_a, 4);
    ASSERT_EQ(upload_file(local_a, remote_path, FLAGS_oss_bucket_prefix), 0);

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // First handle creates rw_ctx with remote_size == 4 MiB and stays open
    // across the external rewrite below.
    void *handle_a = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle_a, &unused);
    ASSERT_EQ(r, 0);
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle_a)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);

    // Another client rewrites the object to a different 8 MiB version.
    std::string local_b = test_path_ + filename + ".b";
    create_random_file(local_b, 8);
    ASSERT_EQ(upload_file(local_b, remote_path, FLAGS_oss_bucket_prefix), 0);

    // The reopen's close-to-open HEAD observes the new remote version.
    void *handle_b = nullptr;
    r = fs_->open(nodeid, O_RDWR, &handle_b, &unused);
    ASSERT_EQ(r, 0);
    ASSERT_EQ(inode->attr.size, 8ULL * 1024 * 1024);

    // Mirror file B, then patch offset 6 MiB: inside v2 but beyond the stale
    // 4 MiB snapshot.
    int local_fd = reopen_mirror(local_b);
    DEFER(::close(local_fd));
    const size_t kPatch = 64 * 1024;
    std::string patch = random_string(kPatch);
    auto w = pwrite_mirror(handle_b, local_fd, patch.data(), kPatch,
                           6 * 1024 * 1024);
    ASSERT_EQ(w, (ssize_t)kPatch);

    r = fs_->release(nodeid, get_file_from_handle(handle_b));
    ASSERT_EQ(r, 0);
    r = fs_->release(nodeid, get_file_from_handle(handle_a));
    ASSERT_EQ(r, 0);

    // Remote must keep all of v2's bytes plus the patch.
    assert_remote_matches_local(filename, local_fd);
  }



  // Regression (close-to-open): same bug, remote shrunk instead of grown.
  // The stale snapshot makes GET-on-write fetch a range beyond the real
  // EOF, so writes into the stale-valid region fail until the snapshot is
  // refreshed.
void Ossfs2RandomWriteTest::verify_close_to_open_refreshes_remote_size_shrink() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_cto_remote_shrink";
    std::string remote_path = parent_path + std::string("/") + filename;

    // v1: 8 MiB remote object.
    std::string local_a = test_path_ + filename + ".a";
    create_random_file(local_a, 8);
    ASSERT_EQ(upload_file(local_a, remote_path, FLAGS_oss_bucket_prefix), 0);

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // First handle creates rw_ctx with remote_size == 8 MiB and stays open
    // across the external rewrite below.
    void *handle_a = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle_a, &unused);
    ASSERT_EQ(r, 0);
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle_a)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);

    // Another client rewrites the object to a shorter 4 MiB version.
    std::string local_b = test_path_ + filename + ".b";
    create_random_file(local_b, 4);
    ASSERT_EQ(upload_file(local_b, remote_path, FLAGS_oss_bucket_prefix), 0);

    // The reopen's close-to-open HEAD observes the new remote version.
    void *handle_b = nullptr;
    r = fs_->open(nodeid, O_RDWR, &handle_b, &unused);
    ASSERT_EQ(r, 0);
    ASSERT_EQ(inode->attr.size, 4ULL * 1024 * 1024);

    // Mirror file B, then write at offset 5 MiB: a hole under the true
    // 4 MiB remote, but inside the stale 8 MiB snapshot.
    int local_fd = reopen_mirror(local_b);
    DEFER(::close(local_fd));
    const size_t kPatch = 64 * 1024;
    std::string patch = random_string(kPatch);
    auto w = pwrite_mirror(handle_b, local_fd, patch.data(), kPatch,
                           5 * 1024 * 1024);
    ASSERT_EQ(w, (ssize_t)kPatch);

    r = fs_->release(nodeid, get_file_from_handle(handle_b));
    ASSERT_EQ(r, 0);
    r = fs_->release(nodeid, get_file_from_handle(handle_a));
    ASSERT_EQ(r, 0);

    // Remote must be v2 plus the zero-filled hole and the patch.
    assert_remote_matches_local(filename, local_fd);
  }



  // Regression: a getattr that refreshes attr.size must also resync
  // rw_ctx->remote_size, else the next flush zero-fills [old, new size).
void Ossfs2RandomWriteTest::verify_getattr_refreshes_remote_size_without_reopen() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_getattr_remote_size";
    std::string remote_path = parent_path + std::string("/") + filename;

    std::string local_a = test_path_ + filename + ".a";
    create_random_file(local_a, 4);
    ASSERT_EQ(upload_file(local_a, remote_path, FLAGS_oss_bucket_prefix), 0);

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // Stays open across the external rewrite below.
    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_EQ(inode->rw_ctx->remote_size, 4ULL * 1024 * 1024);

    // Another client rewrites the object to a larger version.
    std::string local_b = test_path_ + filename + ".b";
    create_random_file(local_b, 8);
    ASSERT_EQ(upload_file(local_b, remote_path, FLAGS_oss_bucket_prefix), 0);

    struct stat gst = {};
    r = fs_->getattr(nodeid, &gst);
    ASSERT_EQ(r, 0);
    ASSERT_EQ(inode->attr.size, 8ULL * 1024 * 1024);
    ASSERT_FALSE(inode->is_dirty);
    EXPECT_EQ(inode->rw_ctx->remote_size, 8ULL * 1024 * 1024)
        << "rw_ctx->remote_size not resynced after getattr refresh";

    // Patch the tail: inside v2 but beyond the stale 4 MiB snapshot. Writing
    // at EOF extends staging to attr.size so the flush succeeds and silently
    // zero-fills the gap instead of failing.
    int local_fd = reopen_mirror(local_b);
    DEFER(::close(local_fd));
    const size_t kPatch = 64 * 1024;
    std::string patch = random_string(kPatch);
    auto w = pwrite_mirror(handle, local_fd, patch.data(), kPatch,
                           8 * 1024 * 1024 - kPatch);
    ASSERT_EQ(w, (ssize_t)kPatch);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);

    // Remote must keep all of v2's bytes plus the patch.
    assert_remote_matches_local(filename, local_fd);
  }



  // Regression: GET-on-write against a remotely EMPTIED object must fail and
  // roll back, not silently zero-fill the chunk and upload zeros later.
void Ossfs2RandomWriteTest::verify_get_on_write_against_emptied_remote() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_remote_emptied";
    std::string remote_path = parent_path + std::string("/") + filename;

    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 1);  // 1 MiB
    ASSERT_EQ(upload_file(local_file, remote_path, FLAGS_oss_bucket_prefix), 0);

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // Stays open across the external replacement below.
    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_EQ(inode->rw_ctx->remote_size, 1ULL * 1024 * 1024);

    std::string empty_file = test_path_ + filename + ".empty";
    create_zero_file(empty_file, 0);
    ASSERT_EQ(upload_file(empty_file, remote_path, FLAGS_oss_bucket_prefix), 0);

    // Partial write into CLEAN chunk 0 triggers GET-on-write on the emptied
    // object (stale remote_size still says 1 MiB).
    const size_t kPatch = 1024;
    std::string patch = random_string(kPatch);
    ssize_t w = write_to_file_handle(handle, patch.data(), kPatch, 0);
    ASSERT_EQ(w, -EINVAL);
    ASSERT_FALSE(inode->is_dirty);
    EXPECT_EQ(inode->rw_ctx->chunks.dirty_chunk_count(), 0u);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);

    // Remote must still be the empty object the other client created.
    auto meta = get_file_meta(filename, FLAGS_oss_bucket_prefix);
    ASSERT_EQ(meta["Content-Length"], "0");
  }



  // Regression: a short write into a whole-covered CLEAN chunk must fail
  // without marking it DIRTY or altering visible data.
void Ossfs2RandomWriteTest::verify_short_write_fails_without_marking_dirty() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_short_write_repair";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 4);  // 4 MiB -> 2 chunks (2 MiB each)
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    const uint64_t CS = fs_->options_.random_write_chunk_size;
    std::string data = random_string(CS);  // whole-cover overwrite of chunk 0

    g_fault_injector->set_injection(
        FaultInjectionId::FI_Pwrite_Staging_Short_Write,
        FaultInjection(/*run_count=*/1, /*skip_count=*/0));
    g_fault_injector->set_injection(
        FaultInjectionId::FI_Pwrite_Staging_Fail,
        FaultInjection(/*run_count=*/1, /*skip_count=*/1));

    ssize_t w = write_to_file_handle(handle, data.data(), CS, 0);

    g_fault_injector->clear_injection(
        FaultInjectionId::FI_Pwrite_Staging_Short_Write);
    g_fault_injector->clear_injection(FaultInjectionId::FI_Pwrite_Staging_Fail);

    ASSERT_LT(w, 0) << "short staging write must fail the whole pwrite";

    // Chunk 0 must stay CLEAN; reads still return the original bytes.
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_FALSE(inode->rw_ctx->chunks.is_dirty(0));

    std::string got(static_cast<size_t>(CS), '\0');
    ssize_t n = read_from_handle(handle, got.data(), CS, 0);
    ASSERT_EQ(n, (ssize_t)CS);
    std::string orig(static_cast<size_t>(CS), '\0');
    ssize_t mr = ::pread(local_fd, &orig[0], CS, 0);
    ASSERT_EQ(mr, (ssize_t)CS);
    EXPECT_EQ(got, orig) << "failed short write altered visible data";

    auto w2 = pwrite_mirror(handle, local_fd, data.data(), CS, 0);
    ASSERT_EQ(w2, (ssize_t)CS);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Regression: a failed write must leave GET-on-write fetched chunks CLEAN.
void Ossfs2RandomWriteTest::verify_failed_write_on_dirty_file_keeps_fetched_chunk_clean() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_dirty_failed_fetch";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 4);  // 4 MiB -> 2 chunks (2 MiB each)
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    const uint64_t CS = fs_->options_.random_write_chunk_size;

    // Make the file DIRTY: patch chunk 0 (partial cover -> GET-on-write).
    const size_t kPatch = 512;
    const off_t kPatchOff = 1024;
    std::string patch = random_string(kPatch);
    auto w0 = pwrite_mirror(handle, local_fd, patch.data(), kPatch, kPatchOff);
    ASSERT_EQ(w0, (ssize_t)kPatch);

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_TRUE(inode->is_dirty);
    ASSERT_TRUE(inode->rw_ctx->chunks.is_dirty(0));

    // Short-write then fail the next write after chunk 1 is fetched.
    patch = random_string(kPatch);
    g_fault_injector->set_injection(
        FaultInjectionId::FI_Pwrite_Staging_Short_Write,
        FaultInjection(/*run_count=*/1, /*skip_count=*/0));
    g_fault_injector->set_injection(
        FaultInjectionId::FI_Pwrite_Staging_Fail,
        FaultInjection(/*run_count=*/1, /*skip_count=*/1));
    ssize_t w = write_to_file_handle(handle, patch.data(), kPatch,
                                     CS + kPatchOff);  // chunk 1
    g_fault_injector->clear_injection(
        FaultInjectionId::FI_Pwrite_Staging_Short_Write);
    g_fault_injector->clear_injection(FaultInjectionId::FI_Pwrite_Staging_Fail);
    ASSERT_LT(w, 0) << "staging write failure must fail the whole pwrite";

    // Chunk 1 must stay CLEAN despite the partial staging write.
    ASSERT_TRUE(inode->is_dirty);
    ASSERT_TRUE(inode->rw_ctx->chunks.is_dirty(0));
    ASSERT_FALSE(inode->rw_ctx->chunks.is_dirty(1));

    // Both regions still read correct content: chunk 0 from staging, chunk 1
    // from OSS.
    std::string got(static_cast<size_t>(CS), '\0');
    std::string orig(static_cast<size_t>(CS), '\0');
    ssize_t n = read_from_handle(handle, got.data(), CS, 0);
    ASSERT_EQ(n, (ssize_t)CS);
    ASSERT_EQ(::pread(local_fd, &orig[0], CS, 0), (ssize_t)CS);
    EXPECT_EQ(got, orig) << "dirty chunk 0 content must survive";

    n = read_from_handle(handle, got.data(), CS, static_cast<off_t>(CS));
    ASSERT_EQ(n, (ssize_t)CS);
    ASSERT_EQ(::pread(local_fd, &orig[0], CS, CS), (ssize_t)CS);
    EXPECT_EQ(got, orig) << "clean chunk 1 must still read the OSS content";

    // Retry succeeds and chunk 1 becomes dirty with the full patch.
    auto w2 =
        pwrite_mirror(handle, local_fd, patch.data(), kPatch, CS + kPatchOff);
    ASSERT_EQ(w2, (ssize_t)kPatch);
    ASSERT_TRUE(inode->rw_ctx->chunks.is_dirty(1));

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // GET-on-write failure: clean file rolls back, dirty file keeps prior
  // data; retry succeeds in both cases.
void Ossfs2RandomWriteTest::verify_get_chunk_fail_on_write_is_retryable() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_get_chunk_fail";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 4);  // 4 MiB -> 2 chunks (2 MiB each)
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());

    // ── Phase A: GET failure on a clean file ──
    const size_t kSize = 64 * 1024;
    std::string data = random_string(kSize);
    g_fault_injector->set_injection(
        FaultInjectionId::FI_RandomWrite_Get_Chunk_Fail,
        FaultInjection(/*run_count=*/1, /*skip_count=*/0));

    ssize_t w = write_to_file_handle(handle, data.data(), kSize, 0);
    ASSERT_LT(w, 0) << "GET-on-write failure must fail the pwrite";

    g_fault_injector->clear_injection(
        FaultInjectionId::FI_RandomWrite_Get_Chunk_Fail);

    ASSERT_FALSE(inode->is_dirty) << "failed write must roll a clean file back";
    ASSERT_EQ(inode->rw_ctx->chunks.dirty_chunk_count(), 0u);

    std::string got(kSize, '\0');
    ssize_t n = read_from_handle(handle, got.data(), kSize, 0);
    ASSERT_EQ(n, (ssize_t)kSize);
    std::string orig(kSize, '\0');
    ASSERT_EQ(::pread(local_fd, &orig[0], kSize, 0), (ssize_t)kSize);
    EXPECT_EQ(got, orig) << "failed GET-on-write altered visible data";

    auto w2 = pwrite_mirror(handle, local_fd, data.data(), kSize, 0);
    ASSERT_EQ(w2, (ssize_t)kSize);

    // ── Phase B: GET failure on an already-dirty file ──
    // Chunk 0 is now dirty; a partial write into chunk 1 needs a GET.
    const uint64_t CS = fs_->options_.random_write_chunk_size;
    const off_t kChunk1Off = static_cast<off_t>(CS + 32 * 1024);
    std::string data2 = random_string(kSize);
    g_fault_injector->set_injection(
        FaultInjectionId::FI_RandomWrite_Get_Chunk_Fail,
        FaultInjection(/*run_count=*/1, /*skip_count=*/0));

    w = write_to_file_handle(handle, data2.data(), kSize, kChunk1Off);
    ASSERT_LT(w, 0);

    g_fault_injector->clear_injection(
        FaultInjectionId::FI_RandomWrite_Get_Chunk_Fail);

    ASSERT_TRUE(inode->is_dirty) << "prior dirty state must survive";
    ASSERT_TRUE(inode->rw_ctx->chunks.is_dirty(0));
    ASSERT_FALSE(inode->rw_ctx->chunks.is_dirty(1));

    got.assign(kSize, '\0');
    n = read_from_handle(handle, got.data(), kSize, 0);
    ASSERT_EQ(n, (ssize_t)kSize);
    EXPECT_EQ(got, data) << "failed write clobbered earlier dirty data";

    w2 = pwrite_mirror(handle, local_fd, data2.data(), kSize, kChunk1Off);
    ASSERT_EQ(w2, (ssize_t)kSize);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Init failure: flush fails without touching OSS, dirty state preserved,
  // retry succeeds.
void Ossfs2RandomWriteTest::verify_init_multipart_fail_is_retryable() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_init_multipart_fail";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);

    // Write > upload_buffer_size (1 MiB) to force the multipart path.
    const size_t kSize = 1536 * 1024;
    std::string data = random_string(kSize);
    auto w = pwrite_mirror(handle, local_fd, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);

    g_fault_injector->set_injection(
        FaultInjectionId::FI_RandomWrite_Init_Multipart_Fail,
        FaultInjection(/*run_count=*/1, /*skip_count=*/0));

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_NE(r, 0) << "flush must propagate init_multipart failure";

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_TRUE(inode->is_dirty)
        << "inode must remain dirty after init failure";
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_GT(inode->rw_ctx->chunks.dirty_chunk_count(), 0u);

    g_fault_injector->clear_injection(
        FaultInjectionId::FI_RandomWrite_Init_Multipart_Fail);

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0) << "retry flush must succeed after fault cleared";

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }


TEST_F(Ossfs2RandomWriteTest, verify_disk_budget_throttled_refresh) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_disk_budget_throttled_refresh();
}

TEST_F(Ossfs2RandomWriteTest, verify_disk_budget_cross_file_growth) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_disk_budget_cross_file_growth();
}

TEST_F(Ossfs2RandomWriteTest, verify_disk_budget_refill_growth_in_window) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_disk_budget_refill_growth_in_window();
}

TEST_F(Ossfs2RandomWriteTest, verify_concurrent_random_writes) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_concurrent_random_writes();
}

TEST_F(Ossfs2RandomWriteTest, verify_concurrent_disk_budget_stale_refresh) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_concurrent_disk_budget_stale_refresh();
}

TEST_F(Ossfs2RandomWriteTest, verify_truncate_resize_open) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_truncate_resize_open();
}

TEST_F(Ossfs2RandomWriteTest, verify_truncate_standalone) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_truncate_standalone();
}

TEST_F(Ossfs2RandomWriteTest, verify_truncate_shrink_then_rewrite_hole) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_truncate_shrink_then_rewrite_hole();
}

TEST_F(Ossfs2RandomWriteTest, verify_truncate_to_zero_open_dirty) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_truncate_to_zero_open_dirty();
}

TEST_F(Ossfs2RandomWriteTest, verify_truncate_open_clean_then_read) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.prefetch_concurrency = 0;  // disable prefetch -> force OssDirectReader
  init(opts);
  verify_truncate_open_clean_then_read();
}

TEST_F(Ossfs2RandomWriteTest, verify_truncate_open_clean_then_write) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_truncate_open_clean_then_write();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_truncate_open_clean_flush_failure_no_crash) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_truncate_open_clean_flush_failure_no_crash();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_flush_releases_staging_and_stays_consistent_multipart) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.upload_buffer_size = 1 * 1024 * 1024;  // force multipart flush path
  init(opts);
  verify_flush_releases_staging_and_stays_consistent();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_flush_releases_staging_and_stays_consistent_single_put) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.upload_buffer_size = 8 * 1024 * 1024;  // force flush_no_multipart path
  init(opts);
  verify_flush_releases_staging_and_stays_consistent();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_flush_failure_multi_writer_keeps_dirty_for_retry) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_flush_failure_multi_writer_keeps_dirty_for_retry();
}

TEST_F(Ossfs2RandomWriteTest, verify_rename_flushes_via_transient_writer) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_rename_flushes_via_transient_writer();
}

TEST_F(Ossfs2RandomWriteTest, verify_truncate_after_rename_uses_new_path) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_truncate_after_rename_uses_new_path();
}

TEST_F(Ossfs2RandomWriteTest, verify_o_trunc_after_rename_uses_new_path) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_o_trunc_after_rename_uses_new_path();
}

TEST_F(Ossfs2RandomWriteTest, verify_close_to_open_refreshes_remote_size) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.close_to_open = true;
  init(opts);
  verify_close_to_open_refreshes_remote_size();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_close_to_open_refreshes_remote_size_shrink) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.close_to_open = true;
  init(opts);
  verify_close_to_open_refreshes_remote_size_shrink();
}

TEST_F(Ossfs2RandomWriteTest, verify_short_write_fails_without_marking_dirty) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_short_write_fails_without_marking_dirty();
}

TEST_F(Ossfs2RandomWriteTest, verify_unlink_dirty_randwrite_discards_flush) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_unlink_dirty_randwrite_discards_flush();
}

TEST_F(Ossfs2RandomWriteTest, verify_unlink_clean_then_write_no_resurrection) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_unlink_clean_then_write_no_resurrection();
}

TEST_F(Ossfs2RandomWriteTest, verify_read_write_after_unlink_hidden) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_read_write_after_unlink_hidden();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_unlink_open_multi_handle_last_release_deletes) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_unlink_open_multi_handle_last_release_deletes();
}

TEST_F(Ossfs2RandomWriteTest, verify_rename_over_open_dst_hides_dst) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_rename_over_open_dst_hides_dst();
}

TEST_F(Ossfs2RandomWriteTest, verify_hide_conflict_retry_succeeds) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_hide_conflict_retry_succeeds();
}

TEST_F(Ossfs2RandomWriteTest, verify_hide_conflict_exhausted_returns_ebusy) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_hide_conflict_exhausted_returns_ebusy();
}

TEST_F(Ossfs2RandomWriteTest, verify_unlink_closed_file_random_mode_no_hide) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_unlink_closed_file_random_mode_no_hide();
}

TEST_F(Ossfs2RandomWriteTest, verify_unlink_open_default_mode_no_hide) {
  INIT_PHOTON();
  init(OssFsOptions{});
  verify_unlink_open_default_mode_no_hide();
}


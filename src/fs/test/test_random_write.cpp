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

DEFINE_string(write_file_cache_dir, "/tmp/ossfs2_rw_staging",
              "write file cache dir");


void Ossfs2RandomWriteTest::verify_empty_create_flush() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_empty";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



void Ossfs2RandomWriteTest::verify_flush_put() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_short_put";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    const size_t kFileSize = 128 * 1024;  // < upload_buffer_size → flush_put
    const size_t kSlice = 4 * 1024;       // 32 slices total
    std::string buf = random_string(kFileSize);

    std::vector<size_t> offsets;
    for (size_t off = 0; off < kFileSize; off += kSlice) offsets.push_back(off);
    std::shuffle(offsets.begin(), offsets.end(),
                 std::mt19937(static_cast<unsigned>(nodeid)));

    for (size_t off : offsets) {
      size_t len = std::min(kSlice, kFileSize - off);
      auto w = pwrite_mirror(handle, local_fd, buf.data() + off, len,
                             static_cast<off_t>(off));
      ASSERT_EQ(w, (ssize_t)len);
    }

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Out-of-order pwrites within a fresh multi-MiB file. Forces several
  // DIRTY_FULL chunks and some PARTIAL chunks.
void Ossfs2RandomWriteTest::verify_out_of_order_writes_multipart() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_out_of_order";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    const size_t kFileSize = 5 * 1024 * 1024 + 7;  // not aligned
    std::string buf = random_string(kFileSize);

    const size_t kSlice = 256 * 1024;
    std::vector<size_t> offsets;
    for (size_t off = 0; off < kFileSize; off += kSlice) offsets.push_back(off);
    std::reverse(offsets.begin(), offsets.end());

    for (size_t off : offsets) {
      size_t len = std::min(kSlice, kFileSize - off);
      auto w = pwrite_mirror(handle, local_fd, buf.data() + off, len,
                             static_cast<off_t>(off));
      ASSERT_EQ(w, (ssize_t)len);
    }

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Sparse extension: pwrite at an offset far beyond the (zero) initial
  // remote size. Bytes in the gap must show up as zeros on OSS.
void Ossfs2RandomWriteTest::verify_sparse_extension_into_hole() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_sparse_extend";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    const size_t kPayloadOff = 5 * 1024 * 1024;
    const size_t kPayloadSize = 64 * 1024;
    std::string payload = random_string(kPayloadSize);
    auto w = pwrite_mirror(handle, local_fd, payload.data(), kPayloadSize,
                           static_cast<off_t>(kPayloadOff));
    ASSERT_EQ(w, (ssize_t)kPayloadSize);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



void Ossfs2RandomWriteTest::verify_partial_write_triggers_get_on_write() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_get_on_write";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, /*size_MB=*/4);
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);

    // The local source file IS our mirror; reopen for RW.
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

    // Overwrite 4 KiB at offset 2.5 MiB → chunk 1 (CLEAN within remote)
    // becomes PARTIAL after GET-on-write.
    const size_t kPatchOff = 2 * 1024 * 1024 + 512 * 1024;
    const size_t kPatchSize = 4 * 1024;
    std::string patch = random_string(kPatchSize);
    auto w = pwrite_mirror(handle, local_fd, patch.data(), kPatchSize,
                           static_cast<off_t>(kPatchOff));
    ASSERT_EQ(w, (ssize_t)kPatchSize);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Whole-chunk overwrite must NOT trigger GET-on-write (no need to fetch
  // the chunk; user data covers it entirely).
void Ossfs2RandomWriteTest::verify_full_chunk_overwrite_skips_get() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_full_chunk_overwrite";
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

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    const uint64_t CS = fs_->options_.random_write_chunk_size;
    std::string patch = random_string(CS);
    auto w = pwrite_mirror(handle, local_fd, patch.data(), CS, 0);
    ASSERT_EQ(w, (ssize_t)CS);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Pwrite spanning multiple chunks: first / last chunks become PARTIAL
  // (require GET if pre-existed), middle chunks become DIRTY_FULL.
void Ossfs2RandomWriteTest::verify_pwrite_spans_chunks() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_span_chunks";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 8);  // 8 MiB → 4 chunks (chunk_size 2MiB)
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

    // Write [1.5 MiB, 6.5 MiB): chunks 0 (PARTIAL tail), 1+2 (DIRTY_FULL),
    // 3 (PARTIAL head).
    const size_t kOff = 1536 * 1024;
    const size_t kLen = 5 * 1024 * 1024;
    std::string patch = random_string(kLen);
    auto w = pwrite_mirror(handle, local_fd, patch.data(), kLen,
                           static_cast<off_t>(kOff));
    ASSERT_EQ(w, (ssize_t)kLen);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // O_TRUNC handling in random-write mode, across three sub-cases:
  //   1. O_TRUNC on an existing remote object, no writes → remote empty.
  //   2. O_TRUNC then a small pwrite → remote holds only the new bytes.
  //   3. O_TRUNC on a shared, already-dirty ctx → exercises the non-first-ctx
  //      branch of OssRandomWriter::open (ftruncate(staging, 0) + erase
  //      chunks).
void Ossfs2RandomWriteTest::verify_o_trunc() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    // ── Sub-cases 1 & 2: existing remote object, opened sequentially. ──
    {
      std::string filename = "rw_otrunc";
      std::string local_file = test_path_ + filename + ".src";
      create_random_file(local_file, 4);
      int rr =
          upload_file(local_file, parent_path + std::string("/") + filename,
                      FLAGS_oss_bucket_prefix);
      ASSERT_EQ(rr, 0);
      int local_fd = reopen_mirror(local_file);
      DEFER(::close(local_fd));

      uint64_t nodeid = 0;
      struct stat st;
      int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
      ASSERT_EQ(r, 0);
      DEFER(fs_->forget(nodeid, 1));

      // Sub-case 1: O_TRUNC with no writes → remote becomes empty.
      {
        void *handle = nullptr;
        bool unused = false;
        r = fs_->open(nodeid, O_RDWR | O_TRUNC, &handle, &unused);
        ASSERT_EQ(r, 0);
        truncate_mirror(local_fd, 0);
        r = fs_->release(nodeid, get_file_from_handle(handle));
        ASSERT_EQ(r, 0);
        assert_remote_matches_local(filename, local_fd);
      }

      // Sub-case 2: O_TRUNC on the now-empty remote, then pwrite small
      // payload → remote contains only the new bytes (no leftover from any
      // earlier state).
      {
        void *handle = nullptr;
        bool unused = false;
        r = fs_->open(nodeid, O_RDWR | O_TRUNC, &handle, &unused);
        ASSERT_EQ(r, 0);
        truncate_mirror(local_fd, 0);

        const size_t kSize = 64 * 1024;
        std::string data = random_string(kSize);
        auto w = pwrite_mirror(handle, local_fd, data.data(), kSize, 0);
        ASSERT_EQ(w, (ssize_t)kSize);

        r = fs_->release(nodeid, get_file_from_handle(handle));
        ASSERT_EQ(r, 0);
        assert_remote_matches_local(filename, local_fd);
      }
    }

    // ── Sub-case 3: O_TRUNC on a shared, already-dirty ctx. ──
    {
      std::string filename = "rw_otrunc_shared";
      uint64_t nodeid = 0;
      void *handle_a = nullptr;
      struct stat st;
      int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS,
                               0777, 0, 0, 0, &nodeid, &st, &handle_a);
      ASSERT_EQ(r, 0);
      DEFER(fs_->forget(nodeid, 1));

      int local_fd = open_fresh_mirror(filename);
      DEFER(::close(local_fd));

      const size_t kASize = 1024 * 1024;
      std::string da = random_string(kASize);
      auto wa = pwrite_mirror(handle_a, local_fd, da.data(), kASize, 0);
      ASSERT_EQ(wa, (ssize_t)kASize);

      // Handle B opens with O_TRUNC; mirror gets truncated to 0.
      void *handle_b = nullptr;
      bool unused = false;
      r = fs_->open(nodeid, O_RDWR | O_TRUNC, &handle_b, &unused);
      ASSERT_EQ(r, 0);
      truncate_mirror(local_fd, 0);

      const size_t kBSize = 4 * 1024;
      std::string db = random_string(kBSize);
      auto wb = pwrite_mirror(handle_b, local_fd, db.data(), kBSize, 0);
      ASSERT_EQ(wb, (ssize_t)kBSize);

      r = fs_->release(nodeid, get_file_from_handle(handle_a));
      ASSERT_EQ(r, 0);
      r = fs_->release(nodeid, get_file_from_handle(handle_b));
      ASSERT_EQ(r, 0);
      assert_remote_matches_local(filename, local_fd);
    }
  }



  // Full lifecycle of RandomWriteContext across multiple scenarios.
void Ossfs2RandomWriteTest::verify_ctx_torn_down_after_release() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_lifecycle";
    uint64_t nodeid = 0;
    void *handle_a = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle_a);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle_a)->get_inode());
    ASSERT_NE(inode, nullptr);

    // ── Step 1+2: ctx created by open(O_CREAT), pwrite makes it dirty ──
    ASSERT_NE(inode->rw_ctx, nullptr) << "ctx must exist after create";
    ASSERT_EQ(inode->rw_ctx->ref_count, 1);

    const size_t kSize = 8 * 1024;
    std::string data = random_string(kSize);
    auto w = write_to_file_handle(handle_a, data.c_str(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);
    ASSERT_TRUE(inode->is_dirty) << "inode should be dirty after pwrite";
    ASSERT_GE(inode->rw_ctx->staging_fd, 0) << "staging_fd should be open";

    // ── Step 3: second handle shares ctx, ref_count bumps ──
    void *handle_b = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle_b, &unused);
    ASSERT_EQ(r, 0);
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_EQ(inode->rw_ctx->ref_count, 2);

    // ── Step 4: release handle_b → ref_count=1, ctx survives ──
    // Note: handle_b's close triggers flush (is_dirty=true from handle_a).
    // After flush succeeds, mark_clean() clears is_dirty. This is expected:
    // the data handle_a wrote has been persisted by handle_b's flush.
    r = fs_->release(nodeid, get_file_from_handle(handle_b));
    ASSERT_EQ(r, 0);
    ASSERT_NE(inode->rw_ctx, nullptr)
        << "ctx must survive while handle_a still holds a ref";
    ASSERT_EQ(inode->rw_ctx->ref_count, 1);

    // ── Step 5: release handle_a → ref_count=0, ctx torn down ──
    r = fs_->release(nodeid, get_file_from_handle(handle_a));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(inode->rw_ctx, nullptr)
        << "ctx must be torn down after last writer releases";
    EXPECT_FALSE(inode->is_dirty)
        << "inode must be clean after all writers close";

    // ── Step 6: re-open same inode → brand new ctx ──
    void *handle_c = nullptr;
    r = fs_->open(nodeid, O_RDWR, &handle_c, &unused);
    ASSERT_EQ(r, 0);
    ASSERT_NE(inode->rw_ctx, nullptr) << "fresh ctx must be created on re-open";
    ASSERT_EQ(inode->rw_ctx->ref_count, 1);
    // remote_size must reflect what was successfully flushed earlier.
    EXPECT_EQ(inode->rw_ctx->remote_size, (uint64_t)kSize)
        << "new ctx should snapshot the current remote size";

    // Write something to exercise the new ctx, then release.
    std::string data2 = random_string(kSize);
    w = write_to_file_handle(handle_c, data2.c_str(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);

    // ── Step 7: release → ctx torn down again ──
    r = fs_->release(nodeid, get_file_from_handle(handle_c));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(inode->rw_ctx, nullptr)
        << "ctx must be torn down after second cycle";
    EXPECT_FALSE(inode->is_dirty);
  }



  // Multipart fast path: rewrite only chunk 0, leave the rest of a
  // multi-MiB remote intact. The unmodified parts must end up reusing
  // upload_part_copy.
void Ossfs2RandomWriteTest::verify_partial_rewrite_uses_part_copy() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_partial_rewrite";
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

    const uint64_t CS = fs_->options_.random_write_chunk_size;
    std::string patch = random_string(CS);
    auto w = pwrite_mirror(handle, local_fd, patch.data(), CS, 0);
    ASSERT_EQ(w, (ssize_t)CS);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Same chunk written many times: state is DIRTY_FULL after the first
  // whole-chunk write; subsequent writes within it must not re-trigger
  // GET-on-write or change state machine behavior.
void Ossfs2RandomWriteTest::verify_repeated_writes_same_chunk() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_repeat_same_chunk";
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
    std::string base = random_string(CS);
    auto w1 = pwrite_mirror(handle, local_fd, base.data(), CS, 0);
    ASSERT_EQ(w1, (ssize_t)CS);

    for (int i = 0; i < 100; ++i) {
      size_t off = static_cast<size_t>(rand()) % (CS - 256);
      size_t len = 1 + (static_cast<size_t>(rand()) % 256);
      std::string s = random_string(len);
      auto w = pwrite_mirror(handle, local_fd, s.data(), len,
                             static_cast<off_t>(off));
      ASSERT_EQ(w, (ssize_t)len);
    }

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Cross flush boundary: flush mid-stream, then continue writing.
void Ossfs2RandomWriteTest::verify_flush_mid_cycle_then_continue() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_flush_mid";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    const size_t kFirst = 64 * 1024;
    const size_t kSecond = 64 * 1024;
    std::string a = random_string(kFirst);
    std::string b = random_string(kSecond);

    auto w1 = pwrite_mirror(handle, local_fd, a.data(), kFirst, 0);
    ASSERT_EQ(w1, (ssize_t)kFirst);

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);

    auto w2 = pwrite_mirror(handle, local_fd, b.data(), kSecond,
                            static_cast<off_t>(kFirst));
    ASSERT_EQ(w2, (ssize_t)kSecond);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



void Ossfs2RandomWriteTest::verify_multi_handle_cooperative_write() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_multi_handle_coop";
    uint64_t nodeid = 0;
    void *handle_a = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle_a);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    // A dirties the shared ctx on first write; ref_count of ctx is 1.
    const size_t kASize = 256 * 1024;
    std::string da = random_string(kASize);
    auto wa = pwrite_mirror(handle_a, local_fd, da.data(), kASize, 0);
    ASSERT_EQ(wa, (ssize_t)kASize);

    // B opens WITHOUT O_TRUNC — must share the dirty ctx with A and bump
    // ref_count to 2 without recreating the staging fd.
    void *handle_b = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle_b, &unused);
    ASSERT_EQ(r, 0);

    // B's writes go through the SAME ctx + staging file. ctx is already
    // dirty so B doesn't need to grab the path lock for first-dirty.
    const size_t kBOff = 1 * 1024 * 1024;
    const size_t kBSize = 128 * 1024;
    std::string db = random_string(kBSize);
    auto wb = pwrite_mirror(handle_b, local_fd, db.data(), kBSize,
                            static_cast<off_t>(kBOff));
    ASSERT_EQ(wb, (ssize_t)kBSize);

    // Release A first: this triggers flush of the merged
    // staging contents (A + B). ctx becomes clean but its ref_count is
    // still 1 (held by B), so the ctx and staging survive.
    r = fs_->release(nodeid, get_file_from_handle(handle_a));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);

    // After A's release, ctx is clean. A subsequent B write should be
    // legal: it re-dirties the ctx.
    const size_t kB2Off = 2 * 1024 * 1024;
    const size_t kB2Size = 64 * 1024;
    std::string db2 = random_string(kB2Size);
    auto wb2 = pwrite_mirror(handle_b, local_fd, db2.data(), kB2Size,
                             static_cast<off_t>(kB2Off));
    ASSERT_EQ(wb2, (ssize_t)kB2Size);

    // B's release drops ref_count to 0 and tears the ctx down. The final
    // remote content includes A's first burst, B's mid-stream write, and
    // B's post-A-release tail extension.
    r = fs_->release(nodeid, get_file_from_handle(handle_b));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



void Ossfs2RandomWriteTest::verify_continuous_fsync_cycles() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_continuous_fsync";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    // Three append-style bursts, each separated by an fsync. The second
    // and third fsyncs see remote_size > 0, so the prefix parts can
    // be uploaded via upload_part_copy (the file's contents up to the
    // previous flush boundary are already in OSS as a complete object).
    const size_t kBurst = 1536 * 1024;  // 1.5 MiB, straddles part 1/2
    for (int round = 0; round < 3; ++round) {
      std::string data = random_string(kBurst);
      auto w = pwrite_mirror(handle, local_fd, data.data(), kBurst,
                             static_cast<off_t>(round * kBurst));
      ASSERT_EQ(w, (ssize_t)kBurst);

      r = fsync_file_handle(handle, /*datasync=*/true);
      ASSERT_EQ(r, 0);
      assert_remote_matches_local(filename, local_fd);
    }

    // Final small write + release: still consistent after release path.
    const size_t kTail = 8 * 1024;
    std::string tail = random_string(kTail);
    auto wt = pwrite_mirror(handle, local_fd, tail.data(), kTail,
                            static_cast<off_t>(3 * kBurst));
    ASSERT_EQ(wt, (ssize_t)kTail);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // A single CLEAN chunk that straddles remote_size. With default
  // chunk_size=2 MiB, pre-populate the remote with 1.5 MiB (so chunk 0
  // is CLEAN with [0, 1.5MiB) backed by OSS and [1.5MiB, 2MiB) being a
  // hole), then dirty chunk 1 only. flush_put / flush_multipart must
  // walk chunk 0 via materialize_range and stitch GET (head) + zero-fill
  // (tail) within the same chunk slice.
void Ossfs2RandomWriteTest::verify_chunk_straddles_remote_boundary() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_chunk_straddles";
    std::string local_file = test_path_ + filename + ".src";

    // 1.5 MiB random file — sub-chunk so chunk 0 covers remote tail +
    // hole. create_random_file takes whole MiB; manually craft instead.
    {
      ::unlink(local_file.c_str());
      int fd = ::open(local_file.c_str(), O_RDWR | O_CREAT, 0600);
      ASSERT_GE(fd, 0);
      const size_t kRemoteSize = 1536 * 1024;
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

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    // Write inside chunk 1 only — leave chunk 0 CLEAN. remote_size
    // is 1.5 MiB, so chunk 0 (=[0, 2 MiB)) crosses the remote boundary.
    const uint64_t CS = fs_->options_.random_write_chunk_size;
    ASSERT_EQ(CS, 2u * 1024 * 1024) << "test assumes default 2MiB chunk";
    const size_t kPatchOff = 2u * 1024 * 1024 + 4096;  // chunk 1
    const size_t kPatchSize = 4 * 1024;
    std::string patch = random_string(kPatchSize);
    auto w = pwrite_mirror(handle, local_fd, patch.data(), kPatchSize,
                           static_cast<off_t>(kPatchOff));
    ASSERT_EQ(w, (ssize_t)kPatchSize);

    // flush at release: chunk 0 is rebuilt by materialize_range which
    // emits a GET for [0, 1.5MiB) and zeros for [1.5MiB, 2MiB).
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



void Ossfs2RandomWriteTest::verify_flush_failure_loses_data_cleanly() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_flush_fail";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // Ensure the empty object actually exists on OSS (create_and_flush
    // has a 50% chance of skipping the flush). An explicit fdatasync
    // guarantees the empty put_object lands.
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);

    const size_t kSize = 128 * 1024;
    std::string data = random_string(kSize);
    auto w = write_to_file_handle(handle, data.c_str(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);

    // Inject OSS failure so flush (inside release/close) will fail.
    g_fault_injector->set_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);

    // release → close → flush fails → data lost, error returned.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_NE(r, 0) << "release should propagate flush failure";

    g_fault_injector->clear_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);

    // lookup the inode again — attr cache may have been invalidated by
    // mark_clean, so this may go to OSS. The object must exist (we
    // fdatasync'd above) and be empty (the 128KB flush failed).
    struct stat st2;
    uint64_t nodeid2 = 0;
    r = fs_->lookup(parent, filename.c_str(), &nodeid2, &st2);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid2, 1));

    // attr.size should reflect the remote state (0), not the local-only
    // inflated 128KB.
    ASSERT_EQ(st2.st_size, 0)
        << "attr.size should revert to remote size after flush failure";

    // A fresh open + write + release (without fault) must succeed cleanly
    // on the same inode — proving no state corruption was left behind.
    void *handle2 = nullptr;
    bool unused = false;
    r = fs_->open(nodeid2, O_RDWR, &handle2, &unused);
    ASSERT_EQ(r, 0);

    const size_t kSize2 = 64 * 1024;
    std::string data2 = random_string(kSize2);
    w = write_to_file_handle(handle2, data2.c_str(), kSize2, 0);
    ASSERT_EQ(w, (ssize_t)kSize2);

    r = fs_->release(nodeid2, get_file_from_handle(handle2));
    ASSERT_EQ(r, 0) << "second write cycle must succeed after clean reset";

    // Verify the remote object matches the second write only.
    auto meta = get_file_meta(filename, FLAGS_oss_bucket_prefix);
    ASSERT_EQ(std::to_string(kSize2), meta["Content-Length"]);
    uint64_t expected_crc = cal_crc64(0, (void *)data2.data(), kSize2);
    ASSERT_EQ(std::to_string(expected_crc), meta["X-Oss-Hash-Crc64ecma"]);
  }



  // Hole-only part region in a multipart upload. Pre-populate a small
  // remote, then pwrite far past it: intermediate parts are entirely
  // beyond remote_size and must be uploaded as zero-filled parts.
void Ossfs2RandomWriteTest::verify_multipart_with_hole_parts() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_hole_parts";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 1);  // 1 MiB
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

    const size_t kPayloadOff = 6 * 1024 * 1024;
    const size_t kPayloadSize = 4 * 1024;
    std::string payload = random_string(kPayloadSize);
    auto w = pwrite_mirror(handle, local_fd, payload.data(), kPayloadSize,
                           static_cast<off_t>(kPayloadOff));
    ASSERT_EQ(w, (ssize_t)kPayloadSize);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



void Ossfs2RandomWriteTest::verify_multipart_hole_parts_upload_zeros() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_mp_hole_zeros";
    std::string local_file = test_path_ + filename + ".src";

    // Pre-populate remote with 512 KB (less than chunk_size=2MiB, less than
    // upload_buffer_size=1MiB which we'll configure for multipart).
    {
      ::unlink(local_file.c_str());
      int fd = ::open(local_file.c_str(), O_RDWR | O_CREAT, 0600);
      ASSERT_GE(fd, 0);
      const size_t kRemoteSize = 512 * 1024;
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

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    // Write 4 KB at offset 4 MiB. With upload_buffer_size=1MiB this produces
    // 5 parts: part 1=[0,1M), part 2=[1M,2M), part 3=[2M,3M), part 4=[3M,4M),
    // part 5=[4M,4M+4K). Parts 2-4 are entirely beyond remote_size(512KB)
    // and contain only CLEAN chunks → refill_clean_chunk sees pos>=remote_end
    // and returns 0; upload_part reads zeros from staging fd.
    const size_t kPayloadOff = 4 * 1024 * 1024;
    const size_t kPayloadSize = 4 * 1024;
    std::string payload = random_string(kPayloadSize);
    auto w = pwrite_mirror(handle, local_fd, payload.data(), kPayloadSize,
                           static_cast<off_t>(kPayloadOff));
    ASSERT_EQ(w, (ssize_t)kPayloadSize);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // A short staging pwrite followed by a hard failure must fail the whole
  // write, keep a previously-clean file clean, and succeed on retry.
void Ossfs2RandomWriteTest::verify_partial_pwrite_fails_and_retry_succeeds() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_partial_pwrite_fail";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // create_and_flush randomly skips the flush; force a clean start so the
    // failed-write rollback below is exercised deterministically.
    ASSERT_EQ(fs_->flush(nodeid, get_file_from_handle(handle)), 0);
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_FALSE(inode->is_dirty);

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    const size_t kSize = 64 * 1024;
    std::string data = random_string(kSize);

    // Short_Write fires on the 1st pwrite call (skip=0, run=1): halves r.
    // Fail fires on the 2nd pwrite call (skip=1, run=1): sets r=-1/EIO.
    g_fault_injector->set_injection(
        FaultInjectionId::FI_Pwrite_Staging_Short_Write,
        FaultInjection(/*run_count=*/1, /*skip_count=*/0));
    g_fault_injector->set_injection(
        FaultInjectionId::FI_Pwrite_Staging_Fail,
        FaultInjection(/*run_count=*/1, /*skip_count=*/1));

    ssize_t w = write_to_file_handle(handle, data.data(), kSize, 0);
    ASSERT_LT(w, 0) << "short staging write must fail the whole pwrite";

    g_fault_injector->clear_injection(
        FaultInjectionId::FI_Pwrite_Staging_Short_Write);
    g_fault_injector->clear_injection(FaultInjectionId::FI_Pwrite_Staging_Fail);

    // The failed write must not leave the previously-clean file dirty.
    ASSERT_FALSE(inode->is_dirty);

    auto w2 = pwrite_mirror(handle, local_fd, data.data(), kSize, 0);
    ASSERT_EQ(w2, (ssize_t)kSize);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



void Ossfs2RandomWriteTest::verify_open_create_failure_no_leak() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    const std::string good_dir = fs_->options_.temp_dir;
    const std::string bad_dir = good_dir + "/no_such_subdir_for_test";
    // Make sure the bad dir really doesn't exist.
    std::system(("rm -rf " + bad_dir).c_str());

    // ── Part A: OssFs::creat failure path inside create_internal ──
    {
      std::string filename = "rw_creat_open_fail";
      fs_->options_.temp_dir = bad_dir;

      uint64_t nodeid = 0;
      void *handle = nullptr;
      struct stat st;
      int r = fs_->creat(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777, 0,
                         0, 0, &nodeid, &st, &handle);
      ASSERT_LT(r, 0) << "creat must fail when staging dir is missing";
      ASSERT_EQ(handle, nullptr) << "handle must not be set on failure";

      // Restore the dir and confirm no remote object was created and no
      // local inode was leaked into the global map (lookup → -ENOENT).
      fs_->options_.temp_dir = good_dir;
      uint64_t lookup_id = 0;
      struct stat st2;
      r = fs_->lookup(parent, filename.c_str(), &lookup_id, &st2);
      ASSERT_EQ(r, -ENOENT) << "no remote object must be left behind";

      // Retry creat — must succeed (no leftover state from the failure).
      r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777, 0,
                           0, 0, &nodeid, &st, &handle);
      ASSERT_EQ(r, 0) << "creat after restoring dir must succeed";
      DEFER(fs_->forget(nodeid, 1));
      r = fs_->release(nodeid, get_file_from_handle(handle));
      ASSERT_EQ(r, 0);
    }

    // ── Part B: OssFs::open failure path ──
    {
      std::string filename = "rw_open_fail";
      uint64_t nodeid = 0;
      void *handle = nullptr;
      struct stat st;
      int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS,
                               0777, 0, 0, 0, &nodeid, &st, &handle);
      ASSERT_EQ(r, 0);
      DEFER(fs_->forget(nodeid, 1));

      auto inode =
          static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
      ASSERT_NE(inode, nullptr);

      // Drop the writer side cleanly so rw_ctx is torn down and we have
      // a deterministic baseline for the failure-state assertions below.
      r = fs_->release(nodeid, get_file_from_handle(handle));
      ASSERT_EQ(r, 0);
      ASSERT_EQ(inode->rw_ctx, nullptr);
      ASSERT_EQ(inode->open_ref_cnt, 0);

      // Inject failure: bad staging dir → create_staging returns -ENOENT.
      fs_->options_.temp_dir = bad_dir;

      void *failed_handle = nullptr;
      bool unused = false;
      r = fs_->open(nodeid, O_RDWR, &failed_handle, &unused);
      ASSERT_LT(r, 0) << "open must propagate staging failure";
      EXPECT_EQ(failed_handle, nullptr) << "fh must not be set on failure";
      EXPECT_EQ(inode->rw_ctx, nullptr)
          << "rw_ctx must remain nullptr when create_staging fails";
      EXPECT_EQ(inode->open_ref_cnt, 0)
          << "open_ref_cnt must not be bumped on open failure";
      EXPECT_FALSE(inode->is_dirty)
          << "inode must remain clean when the writer never opened";

      // Restore the dir, retry open → must succeed and leave clean state.
      fs_->options_.temp_dir = good_dir;
      void *handle2 = nullptr;
      r = fs_->open(nodeid, O_RDWR, &handle2, &unused);
      ASSERT_EQ(r, 0) << "open after restoring dir must succeed";
      ASSERT_NE(handle2, nullptr);
      EXPECT_EQ(inode->open_ref_cnt, 1);
      EXPECT_NE(inode->rw_ctx, nullptr);

      r = fs_->release(nodeid, get_file_from_handle(handle2));
      ASSERT_EQ(r, 0);
      EXPECT_EQ(inode->rw_ctx, nullptr);
      EXPECT_EQ(inode->open_ref_cnt, 0);
    }
  }



void Ossfs2RandomWriteTest::verify_flush_multipart_error_not_swallowed_by_abort() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_multipart_abort_error";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    // Ensure baseline: empty object on OSS, clean state.
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);

    // Write > upload_buffer_size (1 MiB) to force flush_multipart path.
    const size_t kSize = 1536 * 1024;  // 1.5 MiB → 2 parts
    std::string data = random_string(kSize);
    auto w = pwrite_mirror(handle, local_fd, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);

    // With parallel upload, all parts race for run_count, so use unlimited
    // to ensure every thread's retries are exhausted.
    g_fault_injector->set_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call,
        FaultInjection(/*run_count=*/std::numeric_limits<uint32_t>::max(),
                       /*skip_count=*/1));

    // fdatasync → flush_multipart: init OK, upload_part fails, abort OK.
    // The original upload error must still be propagated to the caller.
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_NE(r, 0) << "flush must propagate upload_part failure even "
                       "when abort_multipart succeeds";

    // Dirty state must be fully preserved for retry.
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_TRUE(inode->is_dirty)
        << "inode must remain dirty after multipart flush failure";
    ASSERT_NE(inode->rw_ctx, nullptr)
        << "ctx must survive after multipart flush failure";
    ASSERT_GT(inode->rw_ctx->chunks.dirty_chunk_count(), 0u)
        << "chunks must be preserved for retry after multipart failure";

    // Clear injection — retry must succeed.
    g_fault_injector->clear_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0) << "retry flush must succeed after fault cleared";

    // Release and verify final content.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



void Ossfs2RandomWriteTest::verify_flush_multipart_copy_failure_propagated() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    // 1. Pre-populate 3 MiB file on OSS (3 parts with 1 MiB buffer).
    std::string filename = "rw_multipart_copy_fail";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 3);  // 3 MiB
    int rr = upload_file(local_file, parent_path + "/" + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    // 2. Open existing file, dirty only part 3 (offset 2 MiB).
    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    const size_t kPatchOff = 2 * 1024 * 1024;
    const size_t kPatchLen = 1024 * 1024;  // 1 MiB
    std::string patch = random_string(kPatchLen);
    auto w = pwrite_mirror(handle, local_fd, patch.data(), kPatchLen,
                           static_cast<off_t>(kPatchOff));
    ASSERT_EQ(w, (ssize_t)kPatchLen);

    // 3. Inject fault: skip init (1 call), fail all subsequent calls.
    //    Parts 1,2 are CLEAN -> upload_part_copy; Part 3 is DIRTY ->
    //    upload_part. Use unlimited run_count to cover all parallel threads'
    //    retries.
    g_fault_injector->set_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call,
        FaultInjection(/*run_count=*/std::numeric_limits<uint32_t>::max(),
                       /*skip_count=*/1));

    // 4. fdatasync -> flush_multipart fails.
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_NE(r, 0) << "flush must propagate upload_part_copy failure";

    // 5. Dirty state preserved for retry.
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_TRUE(inode->is_dirty);
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_GT(inode->rw_ctx->chunks.dirty_chunk_count(), 0u);

    // 6. Clear injection — retry must succeed.
    g_fault_injector->clear_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0) << "retry flush must succeed after fault cleared";

    // 7. Release and verify data integrity.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Flush failure is retryable via fsync: inject an OSS error on the first
  // fdatasync, verify it fails but is_dirty is preserved; clear injection
  // and retry fdatasync — this time it must succeed.
void Ossfs2RandomWriteTest::verify_flush_failure_is_retryable() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_flush_retry";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    const size_t kSize = 128 * 1024;
    std::string data = random_string(kSize);
    auto w = pwrite_mirror(handle, local_fd, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);

    // Inject OSS failure.
    g_fault_injector->set_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);

    // First fdatasync fails.
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_NE(r, 0) << "flush should fail while fault is injected";

    // Dirty state must be preserved for retry.
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_TRUE(inode->is_dirty)
        << "inode must remain dirty after transient flush failure";
    ASSERT_NE(inode->rw_ctx, nullptr) << "ctx must survive after flush failure";
    ASSERT_GT(inode->rw_ctx->chunks.dirty_chunk_count(), 0u)
        << "chunks must be preserved for retry";

    // Clear injection — OSS calls succeed again.
    g_fault_injector->clear_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);

    // Retry fdatasync — must succeed now.
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0) << "retry flush must succeed after fault cleared";

    // Release cleanly.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);

    // ── Part 2: internal HTTP retry (flush_no_multipart) ──
    // Write again, inject only ONE HTTP-attempt failure so do_http_call's
    // internal retry recovers transparently — flush succeeds directly.
    handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    std::string data2 = random_string(kSize);
    w = pwrite_mirror(handle, local_fd, data2.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);

    g_fault_injector->set_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call,
        FaultInjection(/*run_count=*/1, /*skip_count=*/0));

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0) << "flush must succeed when internal HTTP retry recovers";

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);

    // ── Part 3: internal HTTP retry (flush_multipart) ──
    // Write > upload_buffer_size to trigger multipart path; inject one
    // HTTP-attempt failure so do_http_call's internal retry recovers.
    handle = nullptr;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    const size_t kMultipartSize = 1536 * 1024;  // 1.5 MiB → 2 parts
    std::string data3 = random_string(kMultipartSize);
    w = pwrite_mirror(handle, local_fd, data3.data(), kMultipartSize, 0);
    ASSERT_EQ(w, (ssize_t)kMultipartSize);

    // skip_count=1: let init_multipart_upload through.
    // run_count=1: fail one HTTP attempt inside upload_part's do_http_call;
    // its internal retry succeeds.
    g_fault_injector->set_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call,
        FaultInjection(/*run_count=*/1, /*skip_count=*/1));

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0)
        << "multipart flush must succeed when internal HTTP retry recovers";

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



void Ossfs2RandomWriteTest::verify_disk_space() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    // ── Part A: pwrite path ──
    {
      std::string filename = "rw_diskfull_pwrite";
      uint64_t nodeid = 0;
      void *handle = nullptr;
      struct stat st;
      int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS,
                               0777, 0, 0, 0, &nodeid, &st, &handle);
      ASSERT_EQ(r, 0);
      DEFER(fs_->forget(nodeid, 1));

      const uint64_t saved_free_bytes = fs_->options_.temp_dir_free_bytes;
      const size_t kWriteSize = 64 * 1024;  // 64 KiB per write
      std::string data = random_string(kWriteSize);

      EXPECT_EQ(staging_disk_usage(), 0u);

      // Phase 1: temp_dir_free_bytes is small enough — writes succeed.
      fs_->options_.temp_dir_free_bytes = 1024;  // 1 KiB, trivially satisfiable
      for (int i = 0; i < 4; i++) {
        ssize_t w = write_to_file_handle(handle, data.data(), kWriteSize,
                                         static_cast<off_t>(i * kWriteSize));
        ASSERT_EQ(w, (ssize_t)kWriteSize)
            << "write #" << i << " must succeed with low diskfree";
      }

      EXPECT_EQ(staging_disk_usage(), staging_fd_disk_bytes(handle));

      // Phase 2: set temp_dir_free_bytes to actual_avail, so
      // reserve_randwrite_disk_budget sees avail < reserved + diskfree.
      // Sleep past the refresh window so the cached snapshot expires
      // naturally: the check below runs a real fstatvfs (right after we
      // sample avail) and is guaranteed to reject the write. Writes inside
      // the window are covered by verify_disk_budget_throttled_refresh and
      // verify_disk_budget_cross_file_growth.
      ::usleep(150 * 1000);
      uint64_t usage_before_enospc = staging_disk_usage();
      uint64_t avail = get_disk_avail_bytes();
      fs_->options_.temp_dir_free_bytes = avail;
      ssize_t w = write_to_file_handle(handle, data.data(), kWriteSize,
                                       static_cast<off_t>(4 * kWriteSize));
      ASSERT_EQ(w, -ENOSPC)
          << "pwrite must return -ENOSPC when diskfree >= avail";
      EXPECT_EQ(staging_disk_usage(), usage_before_enospc);

      // Phase 3: restore; keep writing until tracked usage grows past any
      // speculative preallocation.
      fs_->options_.temp_dir_free_bytes = saved_free_bytes;
      const size_t kGrowSize = 1024 * 1024;
      std::string grow_data = random_string(kGrowSize);
      off_t grow_off = static_cast<off_t>(4 * kWriteSize);
      for (int i = 0; i < 8 && staging_disk_usage() <= usage_before_enospc;
           i++, grow_off += kGrowSize) {
        w = write_to_file_handle(handle, grow_data.data(), kGrowSize, grow_off);
        ASSERT_EQ(w, (ssize_t)kGrowSize)
            << "pwrite must succeed after diskfree restored";
      }
      EXPECT_GT(staging_disk_usage(), usage_before_enospc);
      EXPECT_EQ(staging_disk_usage(), staging_fd_disk_bytes(handle));

      r = fs_->release(nodeid, get_file_from_handle(handle));
      ASSERT_EQ(r, 0);
      // Last writer closed: staging usage is released back to zero.
      EXPECT_EQ(staging_disk_usage(), 0u);
    }

    // ── Part B: fetch_chunks (GET-on-write) path ──
    {
      // Pre-populate a multi-chunk file on OSS (4 MiB = 2 chunks with 2MiB).
      std::string filename = "rw_diskfull_fetch";
      std::string local_file = test_path_ + filename + ".src";
      create_random_file(local_file, 4);  // 4 MiB
      int rr = upload_file(local_file, parent_path + "/" + filename,
                           FLAGS_oss_bucket_prefix);
      ASSERT_EQ(rr, 0);
      int local_fd = reopen_mirror(local_file);
      DEFER(::close(local_fd));

      // Open the existing file for random write.
      uint64_t nodeid = 0;
      struct stat st_buf;
      int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st_buf);
      ASSERT_EQ(r, 0);
      DEFER(fs_->forget(nodeid, 1));

      void *handle = nullptr;
      bool unused = false;
      r = fs_->open(nodeid, O_RDWR, &handle, &unused);
      ASSERT_EQ(r, 0);

      const uint64_t saved_free_bytes = fs_->options_.temp_dir_free_bytes;

      // Phase 1: low diskfree — partial write into chunk 0 triggers
      // fetch_chunks and succeeds.
      fs_->options_.temp_dir_free_bytes = 1024;
      const size_t kPatchLen = 512;
      std::string patch = random_string(kPatchLen);
      ssize_t w = write_to_file_handle(handle, patch.data(), kPatchLen, 1024);
      ASSERT_EQ(w, (ssize_t)kPatchLen)
          << "partial write (triggering fetch) must succeed with low diskfree";

      EXPECT_EQ(staging_disk_usage(), staging_fd_disk_bytes(handle));

      // Phase 2: raise diskfree to actual_avail — partial write into chunk 1
      // triggers fetch_chunks which fails the space check. The cache is
      // expired naturally via sleep, see Part A.
      ::usleep(150 * 1000);
      uint64_t usage_before_enospc = staging_disk_usage();
      uint64_t avail = get_disk_avail_bytes();
      fs_->options_.temp_dir_free_bytes = avail;
      const size_t kChunkSize = fs_->options_.random_write_chunk_size;
      w = write_to_file_handle(handle, patch.data(), kPatchLen,
                               static_cast<off_t>(kChunkSize + 1024));
      ASSERT_EQ(w, -ENOSPC)
          << "fetch_chunks must return -ENOSPC when diskfree >= avail";
      // A failed fetch must not change tracked usage.
      EXPECT_EQ(staging_disk_usage(), usage_before_enospc);

      // Phase 3: restore — retry succeeds.
      fs_->options_.temp_dir_free_bytes = saved_free_bytes;
      w = write_to_file_handle(handle, patch.data(), kPatchLen,
                               static_cast<off_t>(kChunkSize + 1024));
      ASSERT_EQ(w, (ssize_t)kPatchLen);
      // chunk 1 fetched too — usage grew and still matches on-disk blocks.
      EXPECT_GT(staging_disk_usage(), usage_before_enospc);
      EXPECT_EQ(staging_disk_usage(), staging_fd_disk_bytes(handle));

      r = fs_->release(nodeid, get_file_from_handle(handle));
      ASSERT_EQ(r, 0);
      EXPECT_EQ(staging_disk_usage(), 0u);
    }

    // ── Part C: flush refill_range path ──
    // A CLEAN chunk refilled from OSS during flush is subject to the same
    // disk-space check; when the disk is full the flush must fail with -ENOSPC
    // and stay retryable (dirty state preserved).
    {
      // Pre-populate a 2-chunk file on OSS (4 MiB, chunk_size 2 MiB).
      std::string filename = "rw_diskfull_refill";
      std::string local_file = test_path_ + filename + ".src";
      create_random_file(local_file, 4);  // 4 MiB
      int rr = upload_file(local_file, parent_path + "/" + filename,
                           FLAGS_oss_bucket_prefix);
      ASSERT_EQ(rr, 0);
      int local_fd = reopen_mirror(local_file);
      DEFER(::close(local_fd));

      uint64_t nodeid = 0;
      struct stat st_buf;
      int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st_buf);
      ASSERT_EQ(r, 0);
      DEFER(fs_->forget(nodeid, 1));

      void *handle = nullptr;
      bool unused = false;
      r = fs_->open(nodeid, O_RDWR, &handle, &unused);
      ASSERT_EQ(r, 0);

      const uint64_t saved_free_bytes = fs_->options_.temp_dir_free_bytes;

      // Dirty only chunk 0 (partial write) with low diskfree; chunk 1 stays
      // CLEAN and must be refilled from OSS at flush time.
      fs_->options_.temp_dir_free_bytes = 1024;
      const size_t kPatchLen = 512;
      std::string patch = random_string(kPatchLen);
      ssize_t w = write_to_file_handle(handle, patch.data(), kPatchLen, 1024);
      ASSERT_EQ(w, (ssize_t)kPatchLen);
      // Dirtying chunk 0 fetched it into staging.
      EXPECT_EQ(staging_disk_usage(), staging_fd_disk_bytes(handle));

      // Raise diskfree to actual avail so the flush-time refill of CLEAN
      // chunk 1 fails. The cache is expired naturally via sleep, see Part A.
      ::usleep(150 * 1000);
      uint64_t usage_before_enospc = staging_disk_usage();
      uint64_t avail = get_disk_avail_bytes();
      fs_->options_.temp_dir_free_bytes = avail;
      r = fsync_file_handle(handle, /*datasync=*/true);
      ASSERT_EQ(r, -ENOSPC)
          << "flush refill_range must return -ENOSPC when diskfree >= avail";

      // Dirty state must be preserved for retry.
      auto inode =
          static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
      ASSERT_TRUE(inode->is_dirty)
          << "inode must remain dirty after flush refill ENOSPC";
      // A failed refill must not change tracked usage.
      EXPECT_EQ(staging_disk_usage(), usage_before_enospc);

      // Restore — flush succeeds on retry.
      fs_->options_.temp_dir_free_bytes = saved_free_bytes;
      r = fsync_file_handle(handle, /*datasync=*/true);
      ASSERT_EQ(r, 0) << "flush must succeed after diskfree restored";
      // Refill of CLEAN chunk 1 grew the staging file; usage still matches.
      EXPECT_EQ(staging_disk_usage(), staging_fd_disk_bytes(handle));

      r = fs_->release(nodeid, get_file_from_handle(handle));
      ASSERT_EQ(r, 0);
      EXPECT_EQ(staging_disk_usage(), 0u);
    }
  }



  // With a long refresh window, only the staging_disk_usage_ growth
  // compensation keeps the ENOSPC check accurate.
void Ossfs2RandomWriteTest::verify_disk_budget_throttled_refresh() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_throttled_budget";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    const uint64_t saved_interval = fs_->staging_avail_refresh_ns_;
    const uint64_t saved_free_bytes = fs_->options_.temp_dir_free_bytes;
    DEFER({
      fs_->staging_avail_refresh_ns_ = saved_interval;
      fs_->options_.temp_dir_free_bytes = saved_free_bytes;
    });

    // A window long enough that no fstatvfs re-runs below.
    fs_->staging_avail_refresh_ns_ = 60ULL * 1000 * 1000 * 1000;  // 60s
    fs_->staging_avail_ts_ns_ = 0;  // force the very next write to refresh

    const size_t kWriteSize = 64 * 1024;
    std::string data = random_string(kWriteSize);

    // Phase 1: warm the cache once, then keep writing inside the window.
    fs_->options_.temp_dir_free_bytes = 1024;
    for (int i = 0; i < 4; i++) {
      ssize_t w = write_to_file_handle(handle, data.data(), kWriteSize,
                                       static_cast<off_t>(i * kWriteSize));
      ASSERT_EQ(w, (ssize_t)kWriteSize)
          << "write #" << i << " must succeed with low diskfree";
    }
    EXPECT_EQ(staging_disk_usage(), staging_fd_disk_bytes(handle));

    // Phase 2: pin diskfree to the effective avail. Without the growth
    // compensation the raw cached avail would pass the budget, so ENOSPC
    // here proves the compensation works; no fstatvfs runs inside the
    // window, so external disk activity cannot affect this check.
    uint64_t usage_before_enospc = staging_disk_usage();
    uint64_t effective = 0;
    ASSERT_EQ(fs_->staging_disk_avail(staging_fd_of(handle), &effective), 0);
    fs_->options_.temp_dir_free_bytes = effective;
    ssize_t w = write_to_file_handle(handle, data.data(), kWriteSize,
                                     static_cast<off_t>(4 * kWriteSize));
    ASSERT_EQ(w, -ENOSPC)
        << "write inside the refresh window must still see our own growth";
    EXPECT_EQ(staging_disk_usage(), usage_before_enospc);

    // Phase 3: restore budget; keep writing until tracked usage grows past
    // any speculative preallocation.
    fs_->options_.temp_dir_free_bytes = saved_free_bytes;
    const size_t kGrowSize = 1024 * 1024;
    std::string grow_data = random_string(kGrowSize);
    off_t grow_off = static_cast<off_t>(4 * kWriteSize);
    for (int i = 0; i < 8 && staging_disk_usage() <= usage_before_enospc;
         i++, grow_off += kGrowSize) {
      w = write_to_file_handle(handle, grow_data.data(), kGrowSize, grow_off);
      ASSERT_EQ(w, (ssize_t)kGrowSize)
          << "pwrite must succeed after diskfree restored";
    }
    EXPECT_GT(staging_disk_usage(), usage_before_enospc);
    EXPECT_EQ(staging_disk_usage(), staging_fd_disk_bytes(handle));

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(staging_disk_usage(), 0u);
  }



  // With a FRESH cached snapshot (inside the refresh window), growth of
  // ANOTHER file's staging bytes must still be compensated so the ENOSPC
  // check stays accurate without any re-running of fstatvfs.
void Ossfs2RandomWriteTest::verify_disk_budget_cross_file_growth() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    uint64_t nodeid_a = 0, nodeid_b = 0;
    void *handle_a = nullptr;
    void *handle_b = nullptr;
    struct stat st;
    int r = create_and_flush(parent, "rw_cross_growth_a", CREATE_BASE_FLAGS,
                             0777, 0, 0, 0, &nodeid_a, &st, &handle_a);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid_a, 1));
    r = create_and_flush(parent, "rw_cross_growth_b", CREATE_BASE_FLAGS, 0777,
                         0, 0, 0, &nodeid_b, &st, &handle_b);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid_b, 1));

    const uint64_t saved_interval = fs_->staging_avail_refresh_ns_;
    const uint64_t saved_free_bytes = fs_->options_.temp_dir_free_bytes;
    DEFER({
      fs_->staging_avail_refresh_ns_ = saved_interval;
      fs_->options_.temp_dir_free_bytes = saved_free_bytes;
    });

    // A window long enough that no fstatvfs re-runs below.
    fs_->staging_avail_refresh_ns_ = 60ULL * 1000 * 1000 * 1000;  // 60s
    fs_->staging_avail_ts_ns_ = 0;  // force the very next write to refresh

    const size_t kWriteSize = 64 * 1024;
    std::string data = random_string(kWriteSize);

    // Warm the avail cache via A with a satisfiable budget.
    fs_->options_.temp_dir_free_bytes = 1024;
    for (int i = 0; i < 4; i++) {
      ssize_t w = write_to_file_handle(handle_a, data.data(), kWriteSize,
                                       static_cast<off_t>(i * kWriteSize));
      ASSERT_EQ(w, (ssize_t)kWriteSize);
    }

    // B grows the staging usage by 1 MiB INSIDE the refresh window.
    const size_t kGrowSize = 1024 * 1024;
    std::string grow_data = random_string(kGrowSize);
    ssize_t w = write_to_file_handle(handle_b, grow_data.data(), kGrowSize, 0);
    ASSERT_EQ(w, (ssize_t)kGrowSize);

    // Pin diskfree to the effective avail. Without the growth compensation
    // the raw cached avail would pass the budget, so ENOSPC here proves
    // ANOTHER file's growth is compensated inside the window.
    uint64_t usage_before_enospc = staging_disk_usage();
    uint64_t effective = 0;
    ASSERT_EQ(fs_->staging_disk_avail(staging_fd_of(handle_a), &effective), 0);
    fs_->options_.temp_dir_free_bytes = effective;
    w = write_to_file_handle(handle_a, data.data(), kWriteSize,
                             static_cast<off_t>(4 * kWriteSize));
    ASSERT_EQ(w, -ENOSPC)
        << "another file's staging growth must be compensated inside the "
           "refresh window";
    EXPECT_EQ(staging_disk_usage(), usage_before_enospc);

    // Restore budget — A's write succeeds again.
    fs_->options_.temp_dir_free_bytes = saved_free_bytes;
    w = write_to_file_handle(handle_a, data.data(), kWriteSize,
                             static_cast<off_t>(4 * kWriteSize));
    ASSERT_EQ(w, (ssize_t)kWriteSize)
        << "write must succeed after diskfree restored";

    r = fs_->release(nodeid_a, get_file_from_handle(handle_a));
    ASSERT_EQ(r, 0);
    r = fs_->release(nodeid_b, get_file_from_handle(handle_b));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(staging_disk_usage(), 0u);
  }



  // Inside the refresh window the avail snapshot never re-runs. The CLEAN
  // chunks refilled during flush must still be accounted incrementally so
  // the flush-time budget check fails with ENOSPC once their growth eats
  // the budget; without the mid-flush accounting every refill check would
  // see the frozen usage and the flush would wrongly succeed.
void Ossfs2RandomWriteTest::verify_disk_budget_refill_growth_in_window() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    // Pre-populate a 4-chunk file on OSS; chunk 0 gets dirtied below,
    // chunks 1..3 stay CLEAN and must be refilled from OSS at flush time.
    const uint64_t chunk_size = fs_->options_.random_write_chunk_size;
    const uint64_t kChunks = 4;
    std::string filename = "rw_refill_budget";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, chunk_size * kChunks / (1024 * 1024));
    int rr = upload_file(local_file, parent_path + "/" + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);

    uint64_t nodeid = 0;
    struct stat st_buf;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st_buf);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    const uint64_t saved_interval = fs_->staging_avail_refresh_ns_;
    const uint64_t saved_free_bytes = fs_->options_.temp_dir_free_bytes;
    DEFER({
      fs_->staging_avail_refresh_ns_ = saved_interval;
      fs_->options_.temp_dir_free_bytes = saved_free_bytes;
    });

    // A window long enough that no fstatvfs re-runs below.
    fs_->staging_avail_refresh_ns_ = 60ULL * 1000 * 1000 * 1000;  // 60s
    fs_->staging_avail_ts_ns_ = 0;  // force the very next write to refresh

    // Dirty only chunk 0 (partial write) with a satisfiable budget; this
    // warms the avail snapshot and fetches chunk 0 into staging.
    fs_->options_.temp_dir_free_bytes = 1024;
    const size_t kPatchLen = 1024;
    std::string patch = random_string(kPatchLen);
    ssize_t w = write_to_file_handle(handle, patch.data(), kPatchLen, 0);
    ASSERT_EQ(w, (ssize_t)kPatchLen);
    EXPECT_EQ(staging_disk_usage(), staging_fd_disk_bytes(handle));

    // Pin the budget INSIDE the window: effective avail minus the growth
    // the flush refill will produce. Refills of chunks 1..2 must pass
    // (boundary-tight), and chunk 3 must then hit ENOSPC because the
    // already-refilled bytes are compensated without any fstatvfs re-run.
    uint64_t effective = 0;
    ASSERT_EQ(fs_->staging_disk_avail(staging_fd_of(handle), &effective), 0);
    ASSERT_GT(effective, 3 * chunk_size) << "test disk has too little room";
    fs_->options_.temp_dir_free_bytes = effective - 2 * chunk_size;

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, -ENOSPC)
        << "flush refill growth inside the refresh window must be accounted";

    // Dirty state must be preserved for retry, and the mid-flush growth of
    // the already-downloaded CLEAN chunks must be visible and accurate.
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_TRUE(inode->is_dirty)
        << "inode must remain dirty after flush refill ENOSPC";
    EXPECT_GT(staging_disk_usage(), chunk_size);
    EXPECT_EQ(staging_disk_usage(), staging_fd_disk_bytes(handle));

    // Restore — flush succeeds on retry.
    fs_->options_.temp_dir_free_bytes = saved_free_bytes;
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0) << "flush must succeed after diskfree restored";
    EXPECT_EQ(staging_disk_usage(), staging_fd_disk_bytes(handle));

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(staging_disk_usage(), 0u);
  }



  // OS threads randomly write to their own files concurrently in the
  // default refresh mode, exercising the concurrent election and cache-hit
  // paths of staging_disk_avail.
void Ossfs2RandomWriteTest::verify_concurrent_random_writes() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    const int kConcurrency = 8;
    const size_t kWriteSize = 64 * 1024;
    const int kChunksPerFile = 4;

    struct WriterCtx {
      uint64_t nodeid = 0;
      void *handle = nullptr;
      std::vector<std::string> chunks;
    };
    std::vector<WriterCtx> ctxs(kConcurrency);

    for (int i = 0; i < kConcurrency; i++) {
      std::string filename = "rw_conc_write_" + std::to_string(i);
      struct stat st;
      int r =
          create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777, 0,
                           0, 0, &ctxs[i].nodeid, &st, &ctxs[i].handle);
      ASSERT_EQ(r, 0);
      for (int c = 0; c < kChunksPerFile; c++) {
        ctxs[i].chunks.push_back(random_string(kWriteSize));
      }
    }
    DEFER({
      for (auto &ctx : ctxs) {
        fs_->forget(ctx.nodeid, 1);
      }
    });

    std::atomic<bool> failed{false};
    std::vector<std::thread> threads;
    for (int i = 0; i < kConcurrency; i++) {
      threads.emplace_back([&, i]() {
        INIT_PHOTON();
        auto &ctx = ctxs[i];
        for (int c = 0; c < kChunksPerFile; c++) {
          ssize_t w =
              write_to_file_handle(ctx.handle, ctx.chunks[c].data(), kWriteSize,
                                   static_cast<off_t>(c * kWriteSize));
          EXPECT_EQ(w, (ssize_t)kWriteSize) << "writer " << i << " chunk " << c;
          if (w != (ssize_t)kWriteSize) {
            failed = true;
            return;
          }
        }
        // Read back and verify the content of each chunk.
        std::string buf(kWriteSize, '\0');
        for (int c = 0; c < kChunksPerFile; c++) {
          ssize_t r = read_from_handle(ctx.handle, buf.data(), kWriteSize,
                                       static_cast<off_t>(c * kWriteSize));
          EXPECT_EQ(r, (ssize_t)kWriteSize) << "writer " << i << " chunk " << c;
          if (r != (ssize_t)kWriteSize || buf != ctx.chunks[c]) {
            failed = true;
            return;
          }
        }
      });
    }
    for (auto &t : threads) t.join();
    ASSERT_FALSE(failed);

    for (auto &ctx : ctxs) {
      int r = fs_->release(ctx.nodeid, get_file_from_handle(ctx.handle));
      ASSERT_EQ(r, 0);
    }
    EXPECT_EQ(staging_disk_usage(), 0u);
  }



  // Concurrent writers hit a stale avail cache at the same moment; every
  // writer must still see an accurate avail (losers run their own fstatvfs
  // instead of serving the stale snapshot).
void Ossfs2RandomWriteTest::verify_concurrent_disk_budget_stale_refresh() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    const int kConcurrency = 8;
    const size_t kWriteSize = 64 * 1024;

    std::vector<uint64_t> nodeids(kConcurrency, 0);
    std::vector<void *> handles(kConcurrency, nullptr);
    std::string data = random_string(kWriteSize);

    for (int i = 0; i < kConcurrency; i++) {
      std::string filename = "rw_conc_budget_" + std::to_string(i);
      struct stat st;
      int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS,
                               0777, 0, 0, 0, &nodeids[i], &st, &handles[i]);
      ASSERT_EQ(r, 0);
    }
    DEFER({
      for (int i = 0; i < kConcurrency; i++) {
        fs_->forget(nodeids[i], 1);
      }
    });

    // Release handles on any exit path so ASSERT failures don't leak the
    // RandomWriteContexts under LSan noise.
    DEFER({
      for (int i = 0; i < kConcurrency; i++) {
        int r = fs_->release(nodeids[i], get_file_from_handle(handles[i]));
        EXPECT_EQ(r, 0);
      }
      EXPECT_EQ(staging_disk_usage(), 0u);
    });

    const uint64_t saved_interval = fs_->staging_avail_refresh_ns_;
    const uint64_t saved_free_bytes = fs_->options_.temp_dir_free_bytes;
    DEFER({
      fs_->staging_avail_refresh_ns_ = saved_interval;
      fs_->options_.temp_dir_free_bytes = saved_free_bytes;
    });

    // A window long enough that the cache never re-refreshes below.
    fs_->staging_avail_refresh_ns_ = 60ULL * 1000 * 1000 * 1000;  // 60s

    // All writers write concurrently and must all observe `expect`.
    auto write_all = [&](off_t off, ssize_t expect) -> bool {
      std::atomic<bool> mismatch{false};
      std::vector<std::thread> threads;
      for (int i = 0; i < kConcurrency; i++) {
        threads.emplace_back([&, i]() {
          INIT_PHOTON();
          ssize_t w =
              write_to_file_handle(handles[i], data.data(), kWriteSize, off);
          EXPECT_EQ(w, expect) << "writer " << i;
          if (w != expect) mismatch = true;
        });
      }
      for (auto &t : threads) t.join();
      return !mismatch;
    };

    // Phase 1: stale-cache burst with a satisfiable budget; every write
    // succeeds.
    fs_->staging_avail_ts_ns_ = 0;  // force a stale-cache burst
    fs_->options_.temp_dir_free_bytes = 1024;
    ASSERT_TRUE(write_all(0, static_cast<ssize_t>(kWriteSize)));

    // Phase 2: unsatisfiable budget; every writer must get -ENOSPC no
    // matter who wins the election. Not pinned to the sampled avail: peer
    // CI workers freeing space on the same fs would let a write slip through.
    fs_->staging_avail_ts_ns_ = 0;
    uint64_t usage_before_enospc = staging_disk_usage();
    fs_->options_.temp_dir_free_bytes = UINT64_MAX / 2;
    ASSERT_TRUE(write_all(static_cast<off_t>(kWriteSize), -ENOSPC));
    EXPECT_EQ(staging_disk_usage(), usage_before_enospc);

    // Phase 3: restore budget; concurrent writes succeed again.
    fs_->options_.temp_dir_free_bytes = saved_free_bytes;
    ASSERT_TRUE(write_all(static_cast<off_t>(kWriteSize),
                          static_cast<ssize_t>(kWriteSize)));
  }


TEST_F(Ossfs2RandomWriteTest, verify_empty_create_flush) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_empty_create_flush();
}

TEST_F(Ossfs2RandomWriteTest, verify_flush_put) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_flush_put();
}

TEST_F(Ossfs2RandomWriteTest, verify_out_of_order_writes_multipart) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_out_of_order_writes_multipart();
}

TEST_F(Ossfs2RandomWriteTest, verify_sparse_extension_into_hole) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_sparse_extension_into_hole();
}

TEST_F(Ossfs2RandomWriteTest, verify_partial_write_triggers_get_on_write) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_partial_write_triggers_get_on_write();
}

TEST_F(Ossfs2RandomWriteTest, verify_full_chunk_overwrite_skips_get) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_full_chunk_overwrite_skips_get();
}

TEST_F(Ossfs2RandomWriteTest, verify_pwrite_spans_chunks) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_pwrite_spans_chunks();
}

TEST_F(Ossfs2RandomWriteTest, verify_o_trunc) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_o_trunc();
}

TEST_F(Ossfs2RandomWriteTest, verify_ctx_torn_down_after_release) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_ctx_torn_down_after_release();
}

TEST_F(Ossfs2RandomWriteTest, verify_partial_rewrite_uses_part_copy) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_partial_rewrite_uses_part_copy();
}

TEST_F(Ossfs2RandomWriteTest, verify_repeated_writes_same_chunk) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_repeated_writes_same_chunk();
}

TEST_F(Ossfs2RandomWriteTest, verify_flush_mid_cycle_then_continue) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_flush_mid_cycle_then_continue();
}

TEST_F(Ossfs2RandomWriteTest, verify_multipart_with_hole_parts) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_multipart_with_hole_parts();
}

TEST_F(Ossfs2RandomWriteTest, verify_multi_handle_cooperative_write) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_multi_handle_cooperative_write();
}

TEST_F(Ossfs2RandomWriteTest, verify_continuous_fsync_cycles) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  // Shrink part size so the file flushes via multipart (not flush_put),
  // exercising the upload_part_copy fast path across fsync cycles.
  opts.upload_buffer_size = 1 * 1024 * 1024;
  // Pin chunk_size so base_part_size stays 1 MiB (align_up would otherwise
  // raise it to the 2 MiB default chunk and reroute the flush to PutObject).
  opts.random_write_chunk_size = 1 * 1024 * 1024;
  init(opts);
  verify_continuous_fsync_cycles();
}

TEST_F(Ossfs2RandomWriteTest, verify_chunk_straddles_remote_boundary) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_chunk_straddles_remote_boundary();
}

TEST_F(Ossfs2RandomWriteTest, verify_flush_failure_loses_data_cleanly) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_flush_failure_loses_data_cleanly();
}

TEST_F(Ossfs2RandomWriteTest, verify_flush_failure_is_retryable) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.upload_buffer_size = 1 * 1024 * 1024;
  init(opts);
  verify_flush_failure_is_retryable();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_flush_multipart_error_not_swallowed_by_abort) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.upload_buffer_size = 1 * 1024 * 1024;
  // Pin chunk_size so base_part_size stays 1 MiB (align_up would otherwise
  // raise it to the 2 MiB default chunk and reroute the flush to PutObject).
  opts.random_write_chunk_size = 1 * 1024 * 1024;
  init(opts);
  verify_flush_multipart_error_not_swallowed_by_abort();
}

TEST_F(Ossfs2RandomWriteTest, verify_partial_pwrite_fails_and_retry_succeeds) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_partial_pwrite_fails_and_retry_succeeds();
}

TEST_F(Ossfs2RandomWriteTest, verify_failed_first_write_rolls_back_clean) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_failed_first_write_rolls_back_clean();
}

TEST_F(Ossfs2RandomWriteTest, verify_open_create_failure_no_leak) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_open_create_failure_no_leak();
}

TEST_F(Ossfs2RandomWriteTest, verify_flush_multipart_copy_failure_propagated) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.upload_buffer_size = 1 * 1024 * 1024;
  init(opts);
  verify_flush_multipart_copy_failure_propagated();
}

TEST_F(Ossfs2RandomWriteTest, verify_multipart_hole_parts_upload_zeros) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.upload_buffer_size = 1 * 1024 * 1024;
  init(opts);
  verify_multipart_hole_parts_upload_zeros();
}

TEST_F(Ossfs2RandomWriteTest, verify_read_fresh_after_prefetch_write_cycle) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_read_fresh_after_prefetch_write_cycle();
}

TEST_F(Ossfs2RandomWriteTest, verify_read_while_write_mixed_sources) {
  SET_TEST_MODE(kTestOss);
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_read_while_write_mixed_sources();
}

TEST_F(Ossfs2RandomWriteTest, verify_direct_reader_read_while_write) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.prefetch_concurrency = 0;  // disable prefetch -> force OssDirectReader
  init(opts);
  verify_direct_reader_read_while_write();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_read_hole_in_clean_chunk_beyond_remote_size) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_read_hole_in_clean_chunk_beyond_remote_size();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_read_hole_in_clean_chunk_straddling_remote_size) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_read_hole_in_clean_chunk_straddling_remote_size();
}

TEST_F(Ossfs2RandomWriteTest, verify_disk_space) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_disk_space();
}


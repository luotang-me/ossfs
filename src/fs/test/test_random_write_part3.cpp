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


  // Complete failure after all parts uploaded: abort runs, error propagated,
  // dirty state preserved, retry succeeds.
void Ossfs2RandomWriteTest::verify_complete_multipart_fail_aborts_and_retries() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_complete_multipart_fail";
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

    const size_t kSize = 1536 * 1024;
    std::string data = random_string(kSize);
    auto w = pwrite_mirror(handle, local_fd, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);

    g_fault_injector->set_injection(
        FaultInjectionId::FI_RandomWrite_Complete_Multipart_Fail,
        FaultInjection(/*run_count=*/1, /*skip_count=*/0));

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_NE(r, 0) << "flush must propagate complete_multipart failure";

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_TRUE(inode->is_dirty)
        << "inode must remain dirty after complete failure";
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_GT(inode->rw_ctx->chunks.dirty_chunk_count(), 0u);

    g_fault_injector->clear_injection(
        FaultInjectionId::FI_RandomWrite_Complete_Multipart_Fail);

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0) << "retry flush must succeed after fault cleared";

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



void Ossfs2RandomWriteTest::verify_complete_multipart_failure_no_double_abort() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_complete_multipart_fail";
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

    const size_t kSize = 1536 * 1024;
    ASSERT_GT(kSize, fs_->random_write_base_part_size());
    std::string data = random_string(kSize);
    auto w = pwrite_mirror(handle, local_fd, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);

    g_fault_injector->set_injection(
        FaultInjectionId::FI_RandomWrite_Complete_Crc_Mismatch,
        FaultInjection(/*run_count=*/1, /*skip_count=*/0));
    DEFER(g_fault_injector->clear_injection(
        FaultInjectionId::FI_RandomWrite_Complete_Crc_Mismatch));

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, -EIO);
    ASSERT_FALSE(g_fault_injector->is_injection_enabled(
        FaultInjectionId::FI_RandomWrite_Complete_Crc_Mismatch));

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_TRUE(inode->is_dirty);
    ASSERT_NE(inode->rw_ctx, nullptr);
    ASSERT_GT(inode->rw_ctx->chunks.dirty_chunk_count(), 0u);

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);
    ASSERT_FALSE(inode->is_dirty);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Bogus-offset appends must land at EOF, also after in-place writes.
void Ossfs2RandomWriteTest::verify_o_append_offsets_to_eof() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_o_append";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 3);  // 3 MiB spans multiple chunks
    int r = upload_file(local_file, parent_path + std::string("/") + filename,
                        FLAGS_oss_bucket_prefix);
    ASSERT_EQ(r, 0);
    int local_fd = reopen_mirror(local_file);
    DEFER(::close(local_fd));

    uint64_t nodeid = 0;
    struct stat st;
    r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR | O_APPEND, &handle, &unused);
    ASSERT_EQ(r, 0);

    const uint64_t CS = fs_->options_.random_write_chunk_size;
    off_t eof = st.st_size;

    // CS + 4 KiB crosses a chunk boundary to exercise GET-on-write.
    std::string data1 = random_string(CS + 4096);
    ssize_t w = write_to_file_handle(handle, data1.data(), data1.size(), 0);
    ASSERT_EQ(w, (ssize_t)data1.size());
    ASSERT_EQ(::pwrite(local_fd, data1.data(), data1.size(), eof),
              (ssize_t)data1.size());

    std::string got(data1.size(), '\0');
    ssize_t n = read_from_handle(handle, got.data(), got.size(), eof);
    ASSERT_EQ(n, (ssize_t)got.size());
    EXPECT_EQ(got, data1) << "append with offset 0 did not land at EOF";
    eof += static_cast<off_t>(data1.size());

    std::string data2 = random_string(64 * 1024);
    w = write_to_file_handle(handle, data2.data(), data2.size(), 1234);
    ASSERT_EQ(w, (ssize_t)data2.size());
    ASSERT_EQ(::pwrite(local_fd, data2.data(), data2.size(), eof),
              (ssize_t)data2.size());

    got.assign(data2.size(), '\0');
    n = read_from_handle(handle, got.data(), got.size(), eof);
    ASSERT_EQ(n, (ssize_t)got.size());
    EXPECT_EQ(got, data2) << "append with mid-file offset did not land at EOF";
    eof += static_cast<off_t>(data2.size());

    // In-place write via a second handle; appends must still hit EOF.
    void *handle_rw = nullptr;
    r = fs_->open(nodeid, O_RDWR, &handle_rw, &unused);
    ASSERT_EQ(r, 0);

    const size_t kPatch = 512;
    const off_t kPatchOff = 1024;
    std::string patch = random_string(kPatch);
    w = pwrite_mirror(handle_rw, local_fd, patch.data(), kPatch, kPatchOff);
    ASSERT_EQ(w, (ssize_t)kPatch);

    std::string data3 = random_string(8 * 1024);
    w = write_to_file_handle(handle, data3.data(), data3.size(), kPatchOff);
    ASSERT_EQ(w, (ssize_t)data3.size());
    ASSERT_EQ(::pwrite(local_fd, data3.data(), data3.size(), eof),
              (ssize_t)data3.size());
    eof += static_cast<off_t>(data3.size());

    got.resize(static_cast<size_t>(eof));
    n = read_from_handle(handle, got.data(), got.size(), 0);
    ASSERT_EQ(n, (ssize_t)got.size());
    std::string orig(got.size(), '\0');
    ASSERT_EQ(::pread(local_fd, &orig[0], orig.size(), 0),
              (ssize_t)orig.size());
    EXPECT_EQ(got, orig) << "file content diverged from append-only mirror";

    r = fs_->release(nodeid, get_file_from_handle(handle_rw));
    ASSERT_EQ(r, 0);
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }


  // 100 KB base part size → 1 GiB needs 10486 parts > 10000, forcing
  // enlargement.
void Ossfs2RandomWriteTest::verify_dynamic_part_size_enlargement() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_dyn_part_enlarge";
    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    uint64_t nodeid = 0;
    struct stat st;
    void *handle = nullptr;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    write_repeating_data(handle, local_fd, 1024ULL * 1024 * 1024);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0) << "flush must enlarge the part size instead of EFBIG";
    assert_remote_matches_local(filename, local_fd);
  }



  // Same enlargement; pre-populated 1 GiB remote with two dirty patches
  // exercises upload_part_copy + upload_part mixed path.
void Ossfs2RandomWriteTest::verify_dynamic_part_size_copy_mix() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    const uint64_t kFileSize = 1024ULL * 1024 * 1024;
    std::string filename = "rw_dyn_part_copy_mix";
    std::string local_file = test_path_ + filename + ".src";
    {
      ::unlink(local_file.c_str());
      int fd = ::open(local_file.c_str(), O_RDWR | O_CREAT, 0600);
      ASSERT_GE(fd, 0);
      const size_t kBufSize = 1024 * 1024;
      std::string buf = random_string(kBufSize);
      for (uint64_t off = 0; off < kFileSize; off += kBufSize) {
        ssize_t w = ::pwrite(fd, buf.data(), kBufSize, static_cast<off_t>(off));
        ASSERT_EQ(w, static_cast<ssize_t>(kBufSize));
      }
      ::close(fd);
    }
    int rr = upload_file(local_file, parent_path + "/" + filename,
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

    std::string patch = random_string(4096);
    auto w = pwrite_mirror(handle, local_fd, patch.data(), patch.size(),
                           static_cast<off_t>(256 * 1024));
    ASSERT_EQ(w, static_cast<ssize_t>(patch.size()));
    w = pwrite_mirror(handle, local_fd, patch.data(), patch.size(),
                      static_cast<off_t>(kFileSize - 8 * 1024));
    ASSERT_EQ(w, static_cast<ssize_t>(patch.size()));

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // Unlink a dirty random-write file while it is open: the file is hidden
  // (dirty data flushed to the ".fuse_hiddenXXX" object) instead of being
  // deleted. Further writes still land in staging, but the last release must
  // mark the inode stale before close (flush skipped, data discarded), then
  // delete the hidden object and release all staging blocks.
void Ossfs2RandomWriteTest::verify_unlink_dirty_randwrite_discards_flush() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_unlink_dirty";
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

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());

    // Dirty the file, then unlink it while the handle is still open.
    const size_t kSizeA = 128 * 1024;
    std::string data_a = random_string(kSizeA);
    auto w = pwrite_mirror(handle, local_fd, data_a.data(), kSizeA, 0);
    ASSERT_EQ(w, (ssize_t)kSizeA);
    ASSERT_TRUE(inode->is_dirty);

    r = fs_->unlink(parent, filename.c_str());
    ASSERT_EQ(r, 0);
    ASSERT_TRUE(inode->is_hidden);
    ASSERT_FALSE(inode->is_stale);

    // The object moved to the hidden name, carrying the flushed dirty data.
    std::string hidden = hidden_name_of(nodeid, 0);
    EXPECT_EQ(
        "", get_file_meta(filename, FLAGS_oss_bucket_prefix)["Content-Length"]);
    EXPECT_NE("",
              get_file_meta(hidden, FLAGS_oss_bucket_prefix)["Content-Length"]);

    // Writes keep succeeding locally after unlink.
    const size_t kSizeB = 64 * 1024;
    std::string data_b = random_string(kSizeB);
    w = pwrite_mirror(handle, local_fd, data_b.data(), kSizeB,
                      static_cast<off_t>(kSizeA));
    ASSERT_EQ(w, (ssize_t)kSizeB);
    EXPECT_GT(staging_disk_usage(), 0u);

    // Release marks stale before close (flush skipped), then deletes the
    // hidden object.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    ASSERT_FALSE(inode->is_dirty);
    ASSERT_EQ(inode->rw_ctx, nullptr);
    EXPECT_EQ(staging_disk_usage(), 0u) << "staging not released after close";

    // Neither the original name nor the hidden object may survive.
    auto meta = get_file_meta(filename, FLAGS_oss_bucket_prefix);
    EXPECT_EQ("", meta["Content-Length"]);
    EXPECT_EQ("",
              get_file_meta(hidden, FLAGS_oss_bucket_prefix)["Content-Length"]);
  }



  // Unlink a clean random-write file while open, then write through the
  // still-open handle: the new data must stay local-only and vanish on
  // release -- the hidden object is deleted and never resurrected.
void Ossfs2RandomWriteTest::verify_unlink_clean_then_write_no_resurrection() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_unlink_clean_write";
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

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_FALSE(inode->is_dirty);

    r = fs_->unlink(parent, filename.c_str());
    ASSERT_EQ(r, 0);
    ASSERT_TRUE(inode->is_hidden);
    ASSERT_FALSE(inode->is_stale);
    std::string hidden = hidden_name_of(nodeid, 0);
    EXPECT_NE("",
              get_file_meta(hidden, FLAGS_oss_bucket_prefix)["Content-Length"]);

    // Re-dirty the unlinked file through the open handle.
    const size_t kSize = 64 * 1024;
    std::string data = random_string(kSize);
    auto w = pwrite_mirror(handle, local_fd, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);
    ASSERT_TRUE(inode->is_dirty);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    ASSERT_FALSE(inode->is_dirty);
    ASSERT_EQ(inode->rw_ctx, nullptr);
    EXPECT_EQ(staging_disk_usage(), 0u);

    auto meta = get_file_meta(filename, FLAGS_oss_bucket_prefix);
    EXPECT_EQ("", meta["Content-Length"])
        << "stale flush resurrected the deleted object";
    EXPECT_EQ("",
              get_file_meta(hidden, FLAGS_oss_bucket_prefix)["Content-Length"])
        << "hidden object not deleted on the last release";
  }



  // Reads and writes keep working after the file is hidden: clean data is
  // served from the hidden remote object, new writes land in staging and
  // read back correctly.
void Ossfs2RandomWriteTest::verify_read_write_after_unlink_hidden() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_rw_after_unlink";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // Build clean remote content, then hide it.
    const size_t kSize = 512 * 1024;
    std::string data = random_string(kSize);
    auto w = write_to_file_handle(handle, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);

    r = fs_->unlink(parent, filename.c_str());
    ASSERT_EQ(r, 0);
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_TRUE(inode->is_hidden);

    // Clean read: served from the hidden remote object.
    std::string buf(kSize, '\0');
    auto got = read_from_handle(handle, buf.data(), kSize, 0);
    ASSERT_EQ(got, (ssize_t)kSize);
    ASSERT_EQ(buf, data);

    // Overwrite the middle, then read back the merged view.
    const off_t kPatchOff = 256 * 1024;
    const size_t kPatchSize = 64 * 1024;
    std::string patch = random_string(kPatchSize);
    w = write_to_file_handle(handle, patch.data(), kPatchSize, kPatchOff);
    ASSERT_EQ(w, (ssize_t)kPatchSize);
    std::string expected = data;
    expected.replace(kPatchOff, kPatchSize, patch);
    got = read_from_handle(handle, buf.data(), kSize, 0);
    ASSERT_EQ(got, (ssize_t)kSize);
    ASSERT_EQ(buf, expected);

    // Everything vanishes on the last release.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ("", get_file_meta(hidden_name_of(nodeid, 0),
                                FLAGS_oss_bucket_prefix)["Content-Length"]);
    EXPECT_EQ(staging_disk_usage(), 0u);
    expect_no_hidden_objects();
  }



  // Unlink a file held by two handles: the hidden object must survive the
  // first release and be deleted only by the last one.
void Ossfs2RandomWriteTest::verify_unlink_open_multi_handle_last_release_deletes() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_unlink_multi_handle";
    uint64_t nodeid = 0;
    void *h1 = nullptr, *h2 = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &h1);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &h2, &unused);
    ASSERT_EQ(r, 0);
    r = fsync_file_handle(h1, /*datasync=*/true);
    ASSERT_EQ(r, 0);

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(h1)->get_inode());
    std::string hidden = hidden_name_of(nodeid, 0);

    r = fs_->unlink(parent, filename.c_str());
    ASSERT_EQ(r, 0);
    ASSERT_TRUE(inode->is_hidden);
    ASSERT_FALSE(inode->is_stale);
    EXPECT_NE("",
              get_file_meta(hidden, FLAGS_oss_bucket_prefix)["Content-Length"]);

    // First release: the hidden object must survive.
    r = fs_->release(nodeid, get_file_from_handle(h1));
    ASSERT_EQ(r, 0);
    EXPECT_NE("",
              get_file_meta(hidden, FLAGS_oss_bucket_prefix)["Content-Length"]);

    // Last release deletes the hidden object.
    r = fs_->release(nodeid, get_file_from_handle(h2));
    ASSERT_EQ(r, 0);
    EXPECT_EQ("",
              get_file_meta(hidden, FLAGS_oss_bucket_prefix)["Content-Length"]);
    EXPECT_EQ(
        "", get_file_meta(filename, FLAGS_oss_bucket_prefix)["Content-Length"]);
    EXPECT_EQ(staging_disk_usage(), 0u);
    expect_no_hidden_objects();
  }



  // Rename onto an opened dst: the dst is hidden first, the src takes the
  // name, and the hidden object is deleted when the dst handle is released.
void Ossfs2RandomWriteTest::verify_rename_over_open_dst_hides_dst() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string src_name = "rw_hide_src", dst_name = "rw_hide_dst";
    uint64_t src_nodeid = 0, dst_nodeid = 0;
    void *src_handle = nullptr, *dst_handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, src_name.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &src_nodeid, &st, &src_handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(src_nodeid, 1));
    r = create_and_flush(parent, dst_name.c_str(), CREATE_BASE_FLAGS, 0777, 0,
                         0, 0, &dst_nodeid, &st, &dst_handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(dst_nodeid, 1));

    // Distinct src content to tell the overwrite apart.
    std::string data = random_string(64 * 1024);
    auto w = write_to_file_handle(src_handle, data.data(), data.size(), 0);
    ASSERT_EQ(w, (ssize_t)data.size());
    r = fsync_file_handle(src_handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);
    r = fsync_file_handle(dst_handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);

    auto dst_inode =
        static_cast<FileInode *>(get_file_from_handle(dst_handle)->get_inode());
    std::string hidden = hidden_name_of(dst_nodeid, 0);

    r = fs_->rename(parent, src_name.c_str(), parent, dst_name.c_str(), 0);
    ASSERT_EQ(r, 0);
    ASSERT_TRUE(dst_inode->is_hidden);
    ASSERT_FALSE(dst_inode->is_stale);
    EXPECT_NE("",
              get_file_meta(hidden, FLAGS_oss_bucket_prefix)["Content-Length"]);

    // The dst name now serves the src content.
    auto meta = get_file_meta(dst_name, FLAGS_oss_bucket_prefix);
    EXPECT_EQ(std::to_string(data.size()), meta["Content-Length"]);

    // Releasing the last handle of the hidden dst deletes the hidden object.
    r = fs_->release(dst_nodeid, get_file_from_handle(dst_handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ("",
              get_file_meta(hidden, FLAGS_oss_bucket_prefix)["Content-Length"]);
    r = fs_->release(src_nodeid, get_file_from_handle(src_handle));
    ASSERT_EQ(r, 0);

    // The same rename over a DIRTY open dst: its unflushed data must never
    // surface on the dst name, and the hidden object is still reclaimed by
    // the last release.
    std::string src2_name = "rw_hide_src2", dst2_name = "rw_hide_dst2";
    uint64_t src2_nodeid = 0, dst2_nodeid = 0;
    void *src2_handle = nullptr, *dst2_handle = nullptr;
    r = create_and_flush(parent, src2_name.c_str(), CREATE_BASE_FLAGS, 0777, 0,
                         0, 0, &src2_nodeid, &st, &src2_handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(src2_nodeid, 1));
    r = create_and_flush(parent, dst2_name.c_str(), CREATE_BASE_FLAGS, 0777, 0,
                         0, 0, &dst2_nodeid, &st, &dst2_handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(dst2_nodeid, 1));

    std::string src2_data = random_string(64 * 1024);
    w = write_to_file_handle(src2_handle, src2_data.data(), src2_data.size(),
                             0);
    ASSERT_EQ(w, (ssize_t)src2_data.size());
    r = fsync_file_handle(src2_handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);
    // The dst stays dirty: written but deliberately not fsync-ed. A
    // different size keeps it distinguishable from the src content.
    std::string stale_dst_data = random_string(96 * 1024);
    w = write_to_file_handle(dst2_handle, stale_dst_data.data(),
                             stale_dst_data.size(), 0);
    ASSERT_EQ(w, (ssize_t)stale_dst_data.size());

    auto dst2_inode = static_cast<FileInode *>(
        get_file_from_handle(dst2_handle)->get_inode());
    std::string hidden2 = hidden_name_of(dst2_nodeid, 0);

    r = fs_->rename(parent, src2_name.c_str(), parent, dst2_name.c_str(), 0);
    ASSERT_EQ(r, 0);
    ASSERT_TRUE(dst2_inode->is_hidden);

    // The dst name must serve the src content, never the stale dirty data.
    auto meta2 = get_file_meta(dst2_name, FLAGS_oss_bucket_prefix);
    EXPECT_EQ(std::to_string(src2_data.size()), meta2["Content-Length"]);

    r = fs_->release(dst2_nodeid, get_file_from_handle(dst2_handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(
        "", get_file_meta(hidden2, FLAGS_oss_bucket_prefix)["Content-Length"]);
    r = fs_->release(src2_nodeid, get_file_from_handle(src2_handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(staging_disk_usage(), 0u);
    expect_no_hidden_objects();
  }



  // The first hidden name collides with a pre-existing remote object; hide
  // must retry with the next seq and succeed, leaving the decoy untouched.
void Ossfs2RandomWriteTest::verify_hide_conflict_retry_succeeds() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_hide_conflict_retry";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);

    // Plant a decoy at the first hidden name (seq 0) to force -EEXIST.
    std::string decoy0 = hidden_name_of(nodeid, 0);
    std::string decoy_local = make_local_decoy("hide_decoy_retry");
    ASSERT_EQ(upload_file(decoy_local, decoy0, FLAGS_oss_bucket_prefix), 0);
    DEFER(delete_file(decoy0, FLAGS_oss_bucket_prefix));

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    r = fs_->unlink(parent, filename.c_str());
    ASSERT_EQ(r, 0);
    ASSERT_TRUE(inode->is_hidden);

    // Seq 0 is occupied by the decoy; hide must land on seq 1.
    std::string hidden1 = hidden_name_of(nodeid, 1);
    EXPECT_NE(
        "", get_file_meta(hidden1, FLAGS_oss_bucket_prefix)["Content-Length"]);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(
        "", get_file_meta(hidden1, FLAGS_oss_bucket_prefix)["Content-Length"]);
    EXPECT_NE("",
              get_file_meta(decoy0, FLAGS_oss_bucket_prefix)["Content-Length"])
        << "decoy object must not be touched by the retry";
  }



  // All 10 hidden names occupied: hide exhausts its retries, unlink returns
  // -EBUSY, and the file stays fully usable afterwards.
void Ossfs2RandomWriteTest::verify_hide_conflict_exhausted_returns_ebusy() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_hide_conflict_ebusy";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);

    std::string decoy_local = make_local_decoy("hide_decoy_ebusy");
    constexpr uint32_t kMaxRetry = 10;
    for (uint32_t seq = 0; seq < kMaxRetry; ++seq) {
      ASSERT_EQ(upload_file(decoy_local, hidden_name_of(nodeid, seq),
                            FLAGS_oss_bucket_prefix),
                0);
    }
    DEFER(for (uint32_t seq = 0; seq < kMaxRetry; ++seq) {
      delete_file(hidden_name_of(nodeid, seq), FLAGS_oss_bucket_prefix);
    });

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    r = fs_->unlink(parent, filename.c_str());
    ASSERT_EQ(r, -EBUSY);
    ASSERT_FALSE(inode->is_hidden);
    ASSERT_FALSE(inode->is_stale);

    // The file stays fully usable after the failed hide.
    std::string data = random_string(32 * 1024);
    auto w = write_to_file_handle(handle, data.data(), data.size(), 0);
    ASSERT_EQ(w, (ssize_t)data.size());
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(
        std::to_string(data.size()),
        get_file_meta(filename, FLAGS_oss_bucket_prefix)["Content-Length"]);
  }



  // Unlink without any open handle keeps the classic delete path even in
  // random-write mode: no hide, the inode goes stale directly.
void Ossfs2RandomWriteTest::verify_unlink_closed_file_random_mode_no_hide() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_unlink_closed";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());

    // Close the only handle first, then unlink the closed file.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    r = fs_->unlink(parent, filename.c_str());
    ASSERT_EQ(r, 0);
    ASSERT_TRUE(inode->is_stale);
    ASSERT_FALSE(inode->is_hidden);
    EXPECT_EQ(
        "", get_file_meta(filename, FLAGS_oss_bucket_prefix)["Content-Length"]);
    EXPECT_EQ("", get_file_meta(hidden_name_of(nodeid, 0),
                                FLAGS_oss_bucket_prefix)["Content-Length"]);
    expect_no_hidden_objects();
  }



  // Default (sequential) write mode: unlink-while-open keeps the legacy
  // behavior -- the remote object is deleted immediately, no hiding.
void Ossfs2RandomWriteTest::verify_unlink_open_default_mode_no_hide() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_unlink_default_mode";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    r = fs_->unlink(parent, filename.c_str());
    ASSERT_EQ(r, 0);
    ASSERT_TRUE(inode->is_stale);
    ASSERT_FALSE(inode->is_hidden);
    EXPECT_EQ("", get_file_meta(hidden_name_of(nodeid, 0),
                                FLAGS_oss_bucket_prefix)["Content-Length"]);

    // The original name never comes back.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(
        "", get_file_meta(filename, FLAGS_oss_bucket_prefix)["Content-Length"]);
    uint64_t unused_nodeid = 0;
    struct stat unused_st;
    EXPECT_EQ(fs_->lookup(parent, filename.c_str(), &unused_nodeid, &unused_st),
              -ENOENT);
    expect_no_hidden_objects();
  }



  // Concurrent unlink and releases of the same opened file must never
  // deadlock; every round must end with no hidden object left behind.
void Ossfs2RandomWriteTest::verify_concurrent_unlink_release_no_deadlock() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    const int kRounds = 10;
    for (int round = 0; round < kRounds; ++round) {
      std::string filename = "rw_conc_unlink_" + std::to_string(round);
      uint64_t nodeid = 0;
      void *h1 = nullptr, *h2 = nullptr;
      struct stat st;
      int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS,
                               0777, 0, 0, 0, &nodeid, &st, &h1);
      ASSERT_EQ(r, 0);
      bool unused = false;
      ASSERT_EQ(fs_->open(nodeid, O_RDWR, &h2, &unused), 0);
      ASSERT_EQ(fsync_file_handle(h1, /*datasync=*/true), 0);

      std::atomic<int> unlink_ret{0}, rel1_ret{0}, rel2_ret{0};
      std::vector<std::thread> threads;
      threads.emplace_back([&]() {
        INIT_PHOTON();
        unlink_ret = fs_->unlink(parent, filename.c_str());
      });
      threads.emplace_back([&]() {
        INIT_PHOTON();
        rel1_ret = fs_->release(nodeid, get_file_from_handle(h1));
      });
      threads.emplace_back([&]() {
        INIT_PHOTON();
        rel2_ret = fs_->release(nodeid, get_file_from_handle(h2));
      });
      for (auto &t : threads) t.join();
      ASSERT_EQ(unlink_ret, 0) << "round " << round;
      ASSERT_EQ(rel1_ret, 0) << "round " << round;
      ASSERT_EQ(rel2_ret, 0) << "round " << round;
      ASSERT_EQ(fs_->forget(nodeid, 1), 0);
    }
    EXPECT_EQ(staging_disk_usage(), 0u);
    expect_no_hidden_objects();
  }



  // Rename-overwrite and unlink racing on the same opened dst: both paths
  // may hide; whatever the interleaving, there must be no deadlock and no
  // hidden object left behind.
void Ossfs2RandomWriteTest::verify_concurrent_rename_unlink_open_dst_no_deadlock() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    const int kRounds = 8;
    for (int round = 0; round < kRounds; ++round) {
      std::string dst_name = "rw_conc_ru_dst_" + std::to_string(round);
      std::string src_name = "rw_conc_ru_src_" + std::to_string(round);
      uint64_t dst_nodeid = 0, src_nodeid = 0;
      void *dst_handle = nullptr, *src_handle = nullptr;
      struct stat st;
      ASSERT_EQ(create_and_flush(parent, dst_name.c_str(), CREATE_BASE_FLAGS,
                                 0777, 0, 0, 0, &dst_nodeid, &st, &dst_handle),
                0);
      ASSERT_EQ(create_and_flush(parent, src_name.c_str(), CREATE_BASE_FLAGS,
                                 0777, 0, 0, 0, &src_nodeid, &st, &src_handle),
                0);
      // Close src so only the opened dst is hideable.
      ASSERT_EQ(fs_->release(src_nodeid, get_file_from_handle(src_handle)), 0);
      ASSERT_EQ(fsync_file_handle(dst_handle, /*datasync=*/true), 0);

      std::atomic<int> rename_ret{0}, unlink_ret{0};
      std::thread t1([&]() {
        INIT_PHOTON();
        rename_ret =
            fs_->rename(parent, src_name.c_str(), parent, dst_name.c_str(), 0);
      });
      std::thread t2([&]() {
        INIT_PHOTON();
        unlink_ret = fs_->unlink(parent, dst_name.c_str());
      });
      t1.join();
      t2.join();
      ASSERT_EQ(rename_ret, 0) << "round " << round;
      ASSERT_EQ(unlink_ret, 0) << "round " << round;

      // Release the dst handle; any hidden object is deleted here.
      ASSERT_EQ(fs_->release(dst_nodeid, get_file_from_handle(dst_handle)), 0);

      // Clean whatever survived at the dst name (closed -> direct delete).
      // -ESTALE: the racing pair already removed the child (rename hid the
      // open dst, then unlink marked the src inode occupying the name stale).
      int r = fs_->unlink(parent, dst_name.c_str());
      ASSERT_TRUE(r == 0 || r == -ENOENT || r == -ESTALE)
          << "round " << round << " r " << r;
      ASSERT_EQ(fs_->forget(dst_nodeid, 1), 0);
      ASSERT_EQ(fs_->forget(src_nodeid, 1), 0);
    }
    EXPECT_EQ(staging_disk_usage(), 0u);
    expect_no_hidden_objects();
  }



  // Multiple sources are concurrently renamed onto the same dst name while a
  // reader keeps reading the opened dst through its handle. No deadlock, the
  // open reader keeps seeing its original data (the hidden inode stays
  // alive), and dst ends up holding exactly one source's content.
void Ossfs2RandomWriteTest::verify_concurrent_multi_src_rename_to_same_dst_with_reader() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    const int kRounds = 3;
    const size_t kSize = 64 * 1024;
    for (int round = 0; round < kRounds; ++round) {
      std::string dst_name = "rw_conc_mr_dst_" + std::to_string(round);
      uint64_t dst_nodeid = 0;
      void *dst_handle = nullptr;
      struct stat st;
      ASSERT_EQ(create_and_flush(parent, dst_name.c_str(), CREATE_BASE_FLAGS,
                                 0777, 0, 0, 0, &dst_nodeid, &st, &dst_handle),
                0);
      std::string dst_data = random_string(kSize);
      ASSERT_EQ(write_to_file_handle(dst_handle, dst_data.data(), kSize, 0),
                (ssize_t)kSize);
      ASSERT_EQ(fsync_file_handle(dst_handle, /*datasync=*/true), 0);

      // Three closed sources with distinct contents.
      const int kSrcCnt = 3;
      std::vector<uint64_t> src_nodeids(kSrcCnt, 0);
      std::vector<uint64_t> src_crcs;
      for (int i = 0; i < kSrcCnt; ++i) {
        std::string src_name =
            "rw_conc_mr_src_" + std::to_string(round) + "_" + std::to_string(i);
        void *src_handle = nullptr;
        ASSERT_EQ(
            create_and_flush(parent, src_name.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &src_nodeids[i], &st, &src_handle),
            0);
        std::string data = random_string(kSize);
        ASSERT_EQ(write_to_file_handle(src_handle, data.data(), kSize, 0),
                  (ssize_t)kSize);
        ASSERT_EQ(fsync_file_handle(src_handle, /*datasync=*/true), 0);
        src_crcs.push_back(crc_of(data));
        ASSERT_EQ(
            fs_->release(src_nodeids[i], get_file_from_handle(src_handle)), 0);
      }

      // Reader keeps reading the opened dst through its handle; after the
      // first rename hides the dst inode, reads are served from the hidden
      // object and must stay intact.
      std::atomic<bool> stop{false};
      std::atomic<bool> read_ok{true};
      std::thread reader([&]() {
        INIT_PHOTON();
        std::string buf(kSize, '\0');
        while (!stop.load()) {
          auto got = read_from_handle(dst_handle, buf.data(), kSize, 0);
          if (got != (ssize_t)kSize || buf != dst_data) {
            read_ok = false;
            break;
          }
        }
      });

      // All three sources race onto the same dst name.
      std::vector<std::thread> renamers;
      std::vector<int> rename_rets(kSrcCnt, -1);
      for (int i = 0; i < kSrcCnt; ++i) {
        renamers.emplace_back([&, i]() {
          INIT_PHOTON();
          std::string src_name = "rw_conc_mr_src_" + std::to_string(round) +
                                 "_" + std::to_string(i);
          rename_rets[i] = fs_->rename(parent, src_name.c_str(), parent,
                                       dst_name.c_str(), 0);
        });
      }
      for (auto &t : renamers) t.join();
      for (int i = 0; i < kSrcCnt; ++i) {
        ASSERT_EQ(rename_rets[i], 0) << "round " << round << " src " << i;
      }

      stop = true;
      reader.join();
      ASSERT_TRUE(read_ok) << "round " << round;

      // Last release of the hidden dst inode deletes the hidden object.
      ASSERT_EQ(fs_->release(dst_nodeid, get_file_from_handle(dst_handle)), 0);

      // The dst name must hold exactly one source's content.
      uint64_t winner_crc = 0;
      ASSERT_EQ(read_file_in_folder(parent, dst_name, &winner_crc),
                (ssize_t)kSize)
          << "round " << round;
      ASSERT_TRUE(std::find(src_crcs.begin(), src_crcs.end(), winner_crc) !=
                  src_crcs.end())
          << "round " << round;

      int r = fs_->unlink(parent, dst_name.c_str());
      ASSERT_EQ(r, 0) << "round " << round;
      ASSERT_EQ(fs_->forget(dst_nodeid, 1), 0);
      for (auto nodeid : src_nodeids) ASSERT_EQ(fs_->forget(nodeid, 1), 0);
    }
    EXPECT_EQ(staging_disk_usage(), 0u);
    expect_no_hidden_objects();
  }



  // Regression for the delete-under-lock fix: a rename racing the last
  // release moves another file onto the hidden name; either interleaving
  // must keep that file's data alive (the rename is serialized with the
  // delete by the dst inode lock).
void Ossfs2RandomWriteTest::verify_release_delete_serialized_with_rename_to_hidden_name() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    const int kRounds = 5;
    for (int round = 0; round < kRounds; ++round) {
      std::string fname = "rw_race_f_" + std::to_string(round);
      std::string xname = "rw_race_x_" + std::to_string(round);
      uint64_t nodeid = 0, x_nodeid = 0;
      void *handle = nullptr, *x_handle = nullptr;
      struct stat st;
      ASSERT_EQ(create_and_flush(parent, fname.c_str(), CREATE_BASE_FLAGS, 0777,
                                 0, 0, 0, &nodeid, &st, &handle),
                0);
      ASSERT_EQ(fsync_file_handle(handle, /*datasync=*/true), 0);
      ASSERT_EQ(create_and_flush(parent, xname.c_str(), CREATE_BASE_FLAGS, 0777,
                                 0, 0, 0, &x_nodeid, &st, &x_handle),
                0);
      ASSERT_EQ(fsync_file_handle(x_handle, /*datasync=*/true), 0);
      ASSERT_EQ(fs_->release(x_nodeid, get_file_from_handle(x_handle)), 0);

      auto inode =
          static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());

      // Hide f, then race: last release of f (deletes the hidden object)
      // vs a rename moving x onto the hidden name.
      ASSERT_EQ(fs_->unlink(parent, fname.c_str()), 0);
      ASSERT_TRUE(inode->is_hidden);
      std::string hidden(inode->name);

      std::atomic<int> rel_ret{0}, ren_ret{0};
      std::thread t1([&]() {
        INIT_PHOTON();
        rel_ret = fs_->release(nodeid, get_file_from_handle(handle));
      });
      std::thread t2([&]() {
        INIT_PHOTON();
        ren_ret = fs_->rename(parent, xname.c_str(), parent, hidden.c_str(), 0);
      });
      t1.join();
      t2.join();
      ASSERT_EQ(rel_ret, 0) << "round " << round;
      ASSERT_EQ(ren_ret, 0) << "round " << round;

      // x's data must survive at the hidden name under both interleavings.
      EXPECT_NE(
          "", get_file_meta(hidden, FLAGS_oss_bucket_prefix)["Content-Length"])
          << "round " << round << ": racing rename lost its data";
      ASSERT_EQ(delete_file(hidden, FLAGS_oss_bucket_prefix), 0);
      ASSERT_EQ(fs_->forget(nodeid, 1), 0);
      ASSERT_EQ(fs_->forget(x_nodeid, 1), 0);
    }
    EXPECT_EQ(staging_disk_usage(), 0u);
    expect_no_hidden_objects();
  }



  // Chained renames onto the same dst name: each rename hides the current
  // occupant when it is still open, the seq counter keeps advancing, and
  // every hidden object is reclaimed by the last release of its own owner.
void Ossfs2RandomWriteTest::verify_chained_rename_over_open_dst_hides_each() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string dst_name = "rw_chain_dst";
    uint64_t dst_nodeid = 0;
    void *dst_handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, dst_name.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &dst_nodeid, &st, &dst_handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(dst_nodeid, 1));
    auto dst_inode =
        static_cast<FileInode *>(get_file_from_handle(dst_handle)->get_inode());

    // Step 1: closed src1 onto the open dst -> the dst is hidden (seq 0).
    uint64_t src1_nodeid = 0;
    void *src1_handle = nullptr;
    ASSERT_EQ(create_and_flush(parent, "rw_chain_src1", CREATE_BASE_FLAGS, 0777,
                               0, 0, 0, &src1_nodeid, &st, &src1_handle),
              0);
    DEFER(fs_->forget(src1_nodeid, 1));
    ASSERT_EQ(fs_->release(src1_nodeid, get_file_from_handle(src1_handle)), 0);
    ASSERT_EQ(fs_->rename(parent, "rw_chain_src1", parent, dst_name.c_str(), 0),
              0);
    ASSERT_TRUE(dst_inode->is_hidden);
    std::string hidden0 = hidden_name_of(dst_nodeid, 0);
    EXPECT_NE(
        "", get_file_meta(hidden0, FLAGS_oss_bucket_prefix)["Content-Length"]);

    // Step 2: open src2 onto dst -> the closed src1 occupant is replaced
    // directly (no hide), the open src2 takes the dst name.
    uint64_t src2_nodeid = 0;
    void *src2_handle = nullptr;
    ASSERT_EQ(create_and_flush(parent, "rw_chain_src2", CREATE_BASE_FLAGS, 0777,
                               0, 0, 0, &src2_nodeid, &st, &src2_handle),
              0);
    DEFER(fs_->forget(src2_nodeid, 1));
    auto src2_inode = static_cast<FileInode *>(
        get_file_from_handle(src2_handle)->get_inode());
    ASSERT_EQ(fs_->rename(parent, "rw_chain_src2", parent, dst_name.c_str(), 0),
              0);
    ASSERT_FALSE(src2_inode->is_hidden);
    EXPECT_EQ(hidden_name_of(dst_nodeid, 0), hidden0)
        << "seq must not advance without a hide";

    // Step 3: closed src3 onto dst whose occupant (src2) is open -> src2 is
    // hidden with the next seq.
    uint64_t src3_nodeid = 0;
    void *src3_handle = nullptr;
    ASSERT_EQ(create_and_flush(parent, "rw_chain_src3", CREATE_BASE_FLAGS, 0777,
                               0, 0, 0, &src3_nodeid, &st, &src3_handle),
              0);
    DEFER(fs_->forget(src3_nodeid, 1));
    ASSERT_EQ(fs_->release(src3_nodeid, get_file_from_handle(src3_handle)), 0);
    ASSERT_EQ(fs_->rename(parent, "rw_chain_src3", parent, dst_name.c_str(), 0),
              0);
    ASSERT_TRUE(src2_inode->is_hidden);
    std::string hidden1 = hidden_name_of(src2_nodeid, 1);
    EXPECT_NE(
        "", get_file_meta(hidden1, FLAGS_oss_bucket_prefix)["Content-Length"]);

    // Both hidden objects coexist until their owners release.
    r = fs_->release(dst_nodeid, get_file_from_handle(dst_handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(
        "", get_file_meta(hidden0, FLAGS_oss_bucket_prefix)["Content-Length"]);
    EXPECT_NE(
        "", get_file_meta(hidden1, FLAGS_oss_bucket_prefix)["Content-Length"]);
    r = fs_->release(src2_nodeid, get_file_from_handle(src2_handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(
        "", get_file_meta(hidden1, FLAGS_oss_bucket_prefix)["Content-Length"]);

    // The dst name finally serves src3's content.
    auto meta = get_file_meta(dst_name, FLAGS_oss_bucket_prefix);
    EXPECT_NE("", meta["Content-Length"]);
    EXPECT_EQ(staging_disk_usage(), 0u);
    expect_no_hidden_objects();
  }



  // The hidden file is a regular directory entry: if the user unlinks it
  // while its handle is still open, it is hidden again under a new seq, and
  // the last release reclaims the final hidden object.
void Ossfs2RandomWriteTest::verify_unlink_hidden_file_again_hides_nested() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_nested_hide";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));
    ASSERT_EQ(fsync_file_handle(handle, /*datasync=*/true), 0);

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());

    r = fs_->unlink(parent, filename.c_str());
    ASSERT_EQ(r, 0);
    ASSERT_TRUE(inode->is_hidden);
    std::string hidden0 = hidden_name_of(nodeid, 0);
    ASSERT_NE(
        "", get_file_meta(hidden0, FLAGS_oss_bucket_prefix)["Content-Length"]);

    // The user unlinks the hidden name itself; the still-open inode is
    // hidden again under the next seq, and the first hidden name vanishes.
    r = fs_->unlink(parent, hidden0.c_str());
    ASSERT_EQ(r, 0);
    std::string hidden1 = hidden_name_of(nodeid, 1);
    EXPECT_EQ(
        "", get_file_meta(hidden0, FLAGS_oss_bucket_prefix)["Content-Length"]);
    EXPECT_NE(
        "", get_file_meta(hidden1, FLAGS_oss_bucket_prefix)["Content-Length"]);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(
        "", get_file_meta(hidden1, FLAGS_oss_bucket_prefix)["Content-Length"]);
    EXPECT_EQ(staging_disk_usage(), 0u);
    expect_no_hidden_objects();
  }



  // If the user renames the hidden file to a normal name, the last release
  // must still delete it: a logically-unlinked file can never be
  // resurrected under a user-chosen name.
void Ossfs2RandomWriteTest::verify_rename_hidden_file_then_release_deletes_new_name() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_rename_hidden";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));
    ASSERT_EQ(fsync_file_handle(handle, /*datasync=*/true), 0);

    r = fs_->unlink(parent, filename.c_str());
    ASSERT_EQ(r, 0);
    std::string hidden0 = hidden_name_of(nodeid, 0);
    ASSERT_NE(
        "", get_file_meta(hidden0, FLAGS_oss_bucket_prefix)["Content-Length"]);

    // The user "rescues" the hidden file by renaming it to a normal name.
    std::string rescued = "rw_rescued";
    r = fs_->rename(parent, hidden0.c_str(), parent, rescued.c_str(), 0);
    ASSERT_EQ(r, 0);
    EXPECT_EQ(
        "", get_file_meta(hidden0, FLAGS_oss_bucket_prefix)["Content-Length"]);
    EXPECT_NE(
        "", get_file_meta(rescued, FLAGS_oss_bucket_prefix)["Content-Length"]);

    // The last release still deletes it under the new name.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ("",
              get_file_meta(rescued, FLAGS_oss_bucket_prefix)["Content-Length"])
        << "logically-unlinked file must not survive under a new name";
    EXPECT_EQ(staging_disk_usage(), 0u);
    expect_no_hidden_objects();
  }



  // The hidden object may vanish out-of-band (deleted via the OSS console or
  // ossutil); the last release must tolerate the missing object and succeed.
void Ossfs2RandomWriteTest::verify_release_tolerates_hidden_object_deleted_externally() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_hidden_gone";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));
    ASSERT_EQ(fsync_file_handle(handle, /*datasync=*/true), 0);

    r = fs_->unlink(parent, filename.c_str());
    ASSERT_EQ(r, 0);
    std::string hidden0 = hidden_name_of(nodeid, 0);
    ASSERT_NE(
        "", get_file_meta(hidden0, FLAGS_oss_bucket_prefix)["Content-Length"]);

    // Out-of-band delete bypassing the mount.
    ASSERT_EQ(delete_file(hidden0, FLAGS_oss_bucket_prefix), 0);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(staging_disk_usage(), 0u);
    expect_no_hidden_objects();
  }



  // ftruncate through an open handle after unlink hid the file: the
  // truncate succeeds on the hidden inode, keeps it logically dead, and the
  // last release still deletes the hidden object.
void Ossfs2RandomWriteTest::verify_ftruncate_after_unlink_hidden() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_ftrunc_hidden";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    const size_t kSize = 128 * 1024;
    std::string data = random_string(kSize);
    auto w = write_to_file_handle(handle, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);
    ASSERT_EQ(fsync_file_handle(handle, /*datasync=*/true), 0);

    r = fs_->unlink(parent, filename.c_str());
    ASSERT_EQ(r, 0);
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    ASSERT_TRUE(inode->is_hidden);
    std::string hidden0 = hidden_name_of(nodeid, 0);

    // ftruncate on the hidden inode must succeed.
    struct stat sz = {};
    sz.st_size = 48 * 1024;
    struct fuse_file_info fi;
    memset(&fi, 0, sizeof(fi));
    fi.fh = reinterpret_cast<uint64_t>(handle);
    r = fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE, &fi, 0, 0);
    ASSERT_EQ(r, 0);

    // Size updated, reads past the new size are cut off.
    struct stat st2;
    ASSERT_EQ(fs_->getattr(nodeid, &st2), 0);
    ASSERT_EQ(st2.st_size, 48 * 1024);
    std::string buf(kSize, '\0');
    auto got = read_from_handle(handle, buf.data(), kSize, 0);
    ASSERT_EQ(got, 48 * 1024);
    ASSERT_TRUE(std::equal(buf.begin(), buf.begin() + got, data.begin()));

    // The file stays logically dead; the last release deletes the hidden
    // object.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(
        "", get_file_meta(hidden0, FLAGS_oss_bucket_prefix)["Content-Length"]);
    EXPECT_EQ(staging_disk_usage(), 0u);
    expect_no_hidden_objects();
  }



  // truncate(2) by path on a hidden name: the hidden object is still alive,
  // so the truncate applies to it, and the owner's last release still
  // deletes it.
void Ossfs2RandomWriteTest::verify_truncate_hidden_name_by_path() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_trunc_hidden";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    const size_t kSize = 64 * 1024;
    std::string data = random_string(kSize);
    auto w = write_to_file_handle(handle, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);
    ASSERT_EQ(fsync_file_handle(handle, /*datasync=*/true), 0);

    r = fs_->unlink(parent, filename.c_str());
    ASSERT_EQ(r, 0);
    std::string hidden0 = hidden_name_of(nodeid, 0);
    ASSERT_NE(
        "", get_file_meta(hidden0, FLAGS_oss_bucket_prefix)["Content-Length"]);

    // Resolve the hidden name and truncate it by path.
    uint64_t hid_nodeid = 0;
    struct stat hst;
    r = fs_->lookup(parent, hidden0.c_str(), &hid_nodeid, &hst);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(hid_nodeid, 1));
    ASSERT_EQ(hid_nodeid, nodeid);

    struct stat sz = {};
    sz.st_size = 16 * 1024;
    r = fs_->setattr(hid_nodeid, &sz, FUSE_SET_ATTR_SIZE);
    ASSERT_EQ(r, 0);

    // The owner's last release still deletes the hidden object.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    EXPECT_EQ(
        "", get_file_meta(hidden0, FLAGS_oss_bucket_prefix)["Content-Length"]);
    EXPECT_EQ(staging_disk_usage(), 0u);
    expect_no_hidden_objects();
  }



  // While a file is dirty, reading a clean chunk goes straight to OSS; a
  // failing OSS request must propagate to the reader, and the read must
  // recover once the failure clears.
void Ossfs2RandomWriteTest::verify_read_while_write_clean_chunk_oss_failure() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_read_fi";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 4);  // 4 MiB
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    void *handle = nullptr;
    bool unused = false;
    r = fs_->open(nodeid, O_RDWR, &handle, &unused);
    ASSERT_EQ(r, 0);

    // Dirty chunk 0 so reads route through the random-write dirty path.
    const size_t kPatch = 4096;
    std::string patch = random_string(kPatch);
    auto w = write_to_file_handle(handle, patch.data(), kPatch, 0);
    ASSERT_EQ(w, (ssize_t)kPatch);

    const size_t kRead = 8 * 1024;
    std::string buf(kRead, '\0');

    // The dirty chunk reads back from staging.
    auto got = read_from_handle(handle, buf.data(), kRead, 0);
    ASSERT_EQ(got, (ssize_t)kRead);
    ASSERT_EQ(buf.compare(0, kPatch, patch), 0);

    // OSS read of a clean chunk fails -> error propagated.
    g_fault_injector->set_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);
    got = read_from_handle(handle, buf.data(), kRead, 3 * 1024 * 1024);
    ASSERT_LT(got, 0) << "clean-chunk read must propagate OSS failure";
    g_fault_injector->clear_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);
    got = read_from_handle(handle, buf.data(), kRead, 3 * 1024 * 1024);
    ASSERT_EQ(got, (ssize_t)kRead);

    // The retried read must return the original remote data.
    std::string expect(kRead, '\0');
    int local_fd = ::open(local_file.c_str(), O_RDONLY);
    ASSERT_GE(local_fd, 0) << "open source file " << local_file;
    DEFER(::close(local_fd));
    ASSERT_EQ(::pread(local_fd, expect.data(), kRead, 3 * 1024 * 1024),
              (ssize_t)kRead);
    ASSERT_EQ(buf, expect) << "clean-chunk read returned corrupted data";

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
  }



  // Path-refresh coverage around rename: writer get_is_dirty, pwrite
  // phase-A refresh, directory rename with a dirty file inside, and the
  // transient flush failure during rename.
void Ossfs2RandomWriteTest::verify_rename_path_refresh_scenarios() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    // ── Part A: get_is_dirty + pwrite phase-A upload_path refresh ──
    std::string name_a = "rw_path_src";
    std::string name_b = "rw_path_dst";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, name_a.c_str(), CREATE_BASE_FLAGS, 0777, 0,
                             0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    auto *file = get_file_from_handle(handle);
    auto *ofile = dynamic_cast<OssFileHandle *>(file);
    ASSERT_NE(ofile, nullptr);
    auto inode = static_cast<FileInode *>(file->get_inode());

    const size_t kSize = 4096;
    std::string data = random_string(kSize);
    auto w = write_to_file_handle(handle, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);
    ASSERT_TRUE(ofile->get_is_dirty());
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);
    ASSERT_FALSE(ofile->get_is_dirty());

    // Rename the clean file; rw_ctx keeps the stale pre-rename path until
    // the next dirty write refreshes it (phase A).
    r = fs_->rename(parent, name_a.c_str(), parent, name_b.c_str(), 0);
    ASSERT_EQ(r, 0);
    ASSERT_NE(inode->rw_ctx, nullptr);
    std::string stale_path = inode->rw_ctx->upload_path;

    w = write_to_file_handle(handle, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);
    ASSERT_EQ(inode->rw_ctx->upload_path, nodeid_to_path(nodeid))
        << "phase-A must refresh upload_path after rename";
    ASSERT_NE(inode->rw_ctx->upload_path, stale_path);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    auto meta_b = get_file_meta(name_b, FLAGS_oss_bucket_prefix);
    EXPECT_EQ(std::to_string(kSize), meta_b["Content-Length"]);
    auto meta_a = get_file_meta(name_a, FLAGS_oss_bucket_prefix);
    EXPECT_EQ("", meta_a["Content-Length"]);

    // ── Part B: directory rename flushes the dirty file inside ──
    std::string dir_src = "rw_dir_src";
    std::string dir_dst = "rw_dir_dst";
    uint64_t dir_nodeid = 0;
    r = fs_->mkdir(parent, dir_src.c_str(), 0777, 0, 0, 0, &dir_nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(dir_nodeid, 1));

    std::string name_f = "inner_file";
    uint64_t nodeid_f = 0;
    void *handle_f = nullptr;
    r = create_and_flush(dir_nodeid, name_f.c_str(), CREATE_BASE_FLAGS, 0777, 0,
                         0, 0, &nodeid_f, &st, &handle_f);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid_f, 1));
    w = write_to_file_handle(handle_f, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);

    r = fs_->rename(parent, dir_src.c_str(), parent, dir_dst.c_str(), 0);
    ASSERT_EQ(r, 0) << "dir rename must flush dirty inodes underneath";

    r = fs_->release(nodeid_f, get_file_from_handle(handle_f));
    ASSERT_EQ(r, 0);

    uint64_t dir2_nodeid = 0;
    r = fs_->lookup(parent, dir_dst.c_str(), &dir2_nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(dir2_nodeid, 1));
    uint64_t f2_nodeid = 0;
    struct stat st_f;
    r = fs_->lookup(dir2_nodeid, name_f.c_str(), &f2_nodeid, &st_f);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(f2_nodeid, 1));
    EXPECT_EQ(static_cast<size_t>(st_f.st_size), kSize);

    // ── Part C: rename transient writer flush failure ──
    std::string name_g = "rw_flushfail_src";
    std::string name_h = "rw_flushfail_dst";
    uint64_t nodeid_g = 0;
    void *handle_g = nullptr;
    r = create_and_flush(parent, name_g.c_str(), CREATE_BASE_FLAGS, 0777, 0, 0,
                         0, &nodeid_g, &st, &handle_g);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid_g, 1));
    w = write_to_file_handle(handle_g, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);

    // Fail the transient flush; the injection must outlive the HTTP retries.
    g_fault_injector->set_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);
    r = fs_->rename(parent, name_g.c_str(), parent, name_h.c_str(), 0);
    ASSERT_LT(r, 0) << "rename must fail when the transient flush fails";
    g_fault_injector->clear_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);
    r = fs_->rename(parent, name_g.c_str(), parent, name_h.c_str(), 0);
    ASSERT_EQ(r, 0);

    // The dirty data must have been flushed to the new path by the rename,
    // and nothing may remain at the old path.
    auto meta_h = get_file_meta(name_h, FLAGS_oss_bucket_prefix);
    EXPECT_EQ(std::to_string(kSize), meta_h["Content-Length"])
        << "dirty data must be flushed to the rename destination";
    EXPECT_EQ(std::to_string(crc_of(data)), meta_h["X-Oss-Hash-Crc64ecma"]);
    auto meta_g = get_file_meta(name_g, FLAGS_oss_bucket_prefix);
    EXPECT_EQ("", meta_g["Content-Length"])
        << "old path must not keep the object after rename";

    r = fs_->release(nodeid_g, get_file_from_handle(handle_g));
    ASSERT_EQ(r, 0);
  }



  // Standalone (file not open) truncate whose transient writer fails to
  // open because the staging dir disappeared.
void Ossfs2RandomWriteTest::verify_standalone_truncate_open_failure() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    std::string filename = "rw_trunc_openfail";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 1);  // 1 MiB
    int rr = upload_file(local_file, parent_path + std::string("/") + filename,
                         FLAGS_oss_bucket_prefix);
    ASSERT_EQ(rr, 0);

    uint64_t nodeid = 0;
    struct stat st;
    int r = fs_->lookup(parent, filename.c_str(), &nodeid, &st);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    const std::string good_dir = fs_->options_.temp_dir;
    fs_->options_.temp_dir = good_dir + "/no_such_subdir_for_trunc";

    struct stat sz = {};
    sz.st_size = 512 * 1024;
    r = fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE);
    ASSERT_LT(r, 0) << "truncate must fail when the transient open fails";

    fs_->options_.temp_dir = good_dir;
    r = fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE);
    ASSERT_EQ(r, 0);

    auto meta = get_file_meta(filename, FLAGS_oss_bucket_prefix);
    EXPECT_EQ(std::to_string(512 * 1024), meta["Content-Length"]);
  }



  // flush_multipart must return -EFBIG when the base part size itself
  // exceeds the OSS 5 GiB part limit.
void Ossfs2RandomWriteTest::verify_flush_efbig_when_base_part_too_large() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    std::string filename = "rw_efbig";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));
    // Guarantee the empty object exists remotely (create_and_flush may skip
    // the flush); the EFBIG close below reverts attr.size to remote_size.
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);

    const size_t kSize = 4096;
    std::string data = random_string(kSize);
    auto w = write_to_file_handle(handle, data.data(), kSize, 0);
    ASSERT_EQ(w, (ssize_t)kSize);

    // Inflate the logical size past the oversized base part without writing
    // staging bytes; the flush must reject it with EFBIG.
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    {
      std::unique_lock<std::shared_mutex> wl(inode->inode_lock);
      inode->attr.size = 7ULL * 1024 * 1024 * 1024;
    }

    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, -EFBIG);

    // close() drops the unflushed data and reverts to the remote size.
    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_LT(r, 0);
    EXPECT_FALSE(inode->is_dirty);
    EXPECT_EQ(inode->rw_ctx, nullptr);

    auto meta = get_file_meta(filename, FLAGS_oss_bucket_prefix);
    EXPECT_EQ("0", meta["Content-Length"]);
  }



  // Multipart part-level faults: the refill GET of a dirty part fails, and
  // a copy part returns without a CRC64 header.
void Ossfs2RandomWriteTest::verify_multipart_refill_and_copy_crc_faults() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));
    auto parent_path = nodeid_to_path(parent);

    // 4 MiB remote -> two 2 MiB parts; each part spans two 1 MiB chunks so
    // the dirty part still contains clean chunks to refill.
    std::string filename = "rw_mp_part_fi";
    std::string local_file = test_path_ + filename + ".src";
    create_random_file(local_file, 4);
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

    // Dirty chunk 0: part 1 takes the refill+upload path, part 2 stays a
    // server-side copy.
    const size_t kPatch = 4096;
    std::string patch = random_string(kPatch);
    auto w = pwrite_mirror(handle, local_fd, patch.data(), kPatch, 0);
    ASSERT_EQ(w, (ssize_t)kPatch);

    // (a) skip the init call, then fail the first refill GET.
    g_fault_injector->set_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call,
        FaultInjection(std::numeric_limits<uint32_t>::max(), 1));
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_LT(r, 0) << "flush must fail when a part refill fails";
    g_fault_injector->clear_injection(
        FaultInjectionId::FI_OssError_Failed_Without_Call);

    // Retry: flush succeeds, dirty state retained until then.
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0);

    // (b) copy part response without CRC64 header: flush still succeeds
    // and completes without the whole-file CRC.
    w = pwrite_mirror(handle, local_fd, patch.data(), kPatch, 0);
    ASSERT_EQ(w, (ssize_t)kPatch);
    g_fault_injector->set_injection(
        FaultInjectionId::FI_RandomWrite_Copy_Part_No_Crc);
    r = fsync_file_handle(handle, /*datasync=*/true);
    ASSERT_EQ(r, 0) << "missing copy-part CRC must not fail the flush";
    g_fault_injector->clear_injection(
        FaultInjectionId::FI_RandomWrite_Copy_Part_No_Crc);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }



  // The random_write_max_file_size cap rejects any truncate/pwrite that
  // leaves the file above the limit with EFBIG and no state change, while
  // operations at or below the limit succeed. Shrinks that stay above the
  // limit are rejected too (such a size can never be flushed).
void Ossfs2RandomWriteTest::verify_max_file_size_limit() {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    const uint64_t kLimit = fs_->options_.random_write_max_file_size;
    ASSERT_EQ(kLimit, 8ULL * 1024 * 1024) << "test assumes the TEST_F limit";
    const uint64_t saved_limit = kLimit;
    DEFER({ fs_->options_.random_write_max_file_size = saved_limit; });

    std::string filename = "rw_max_size";
    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat st;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &st, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));

    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());

    // create_and_flush may skip the flush, leaving the fresh file dirty;
    // a rejected op must keep whatever state it found.
    const bool dirty_at_start = inode->is_dirty;

    // Truncate extending past the limit fails, leaving no state behind.
    struct stat sz = {};
    sz.st_size = static_cast<off_t>(2 * kLimit);
    r = fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE);
    ASSERT_EQ(r, -EFBIG);
    EXPECT_EQ(inode->attr.size, 0u);
    EXPECT_EQ(inode->is_dirty, dirty_at_start);
    EXPECT_EQ(staging_disk_usage(), 0u);

    // Pwrite crossing the limit fails before touching staging.
    const size_t kLen = 2 * 1024 * 1024 + 4096;
    std::string data = random_string(kLen);
    ssize_t w =
        write_to_file_handle(handle, data.data(), kLen,
                             static_cast<off_t>(kLimit - 2 * 1024 * 1024));
    ASSERT_EQ(w, -EFBIG);
    EXPECT_EQ(inode->is_dirty, dirty_at_start);
    EXPECT_EQ(staging_disk_usage(), 0u);

    // Boundary: a write ending exactly at the limit succeeds.
    const size_t kWriteSize = 2 * 1024 * 1024;
    std::string data2 = random_string(kWriteSize);
    w = write_to_file_handle(handle, data2.data(), kWriteSize,
                             static_cast<off_t>(kLimit - kWriteSize));
    ASSERT_EQ(w, (ssize_t)kWriteSize);
    ASSERT_EQ(::pwrite(local_fd, data2.data(), kWriteSize,
                       static_cast<off_t>(kLimit - kWriteSize)),
              (ssize_t)kWriteSize);

    // Boundary: truncate extending exactly to the limit succeeds.
    sz.st_size = static_cast<off_t>(kLimit);
    r = fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE);
    ASSERT_EQ(r, 0);
    truncate_mirror(local_fd, kLimit);

    // A shrink that stays above the limit is rejected; raising the limit
    // first makes the oversized size reachable, then restoring it re-arms
    // the cap.
    fs_->options_.random_write_max_file_size = 2 * kLimit;
    sz.st_size = static_cast<off_t>(2 * kLimit);
    r = fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE);
    ASSERT_EQ(r, 0);
    truncate_mirror(local_fd, 2 * kLimit);

    fs_->options_.random_write_max_file_size = saved_limit;
    sz.st_size = static_cast<off_t>(kLimit + kLimit / 2);
    r = fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE);
    ASSERT_EQ(r, -EFBIG)
        << "shrink that stays above the limit must be rejected";
    EXPECT_EQ(inode->attr.size, 2 * kLimit);

    // A shrink below the limit succeeds; pwrite at EOF (== the limit)
    // is rejected because it would extend past it.
    sz.st_size = static_cast<off_t>(kLimit / 2);
    r = fs_->setattr(nodeid, &sz, FUSE_SET_ATTR_SIZE);
    ASSERT_EQ(r, 0);
    truncate_mirror(local_fd, kLimit / 2);

    const char one = 'x';
    w = write_to_file_handle(handle, &one, 1, static_cast<off_t>(kLimit));
    ASSERT_EQ(w, -EFBIG);

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }


TEST_F(Ossfs2RandomWriteTest, verify_concurrent_unlink_release_no_deadlock) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_concurrent_unlink_release_no_deadlock();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_concurrent_rename_unlink_open_dst_no_deadlock) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_concurrent_rename_unlink_open_dst_no_deadlock();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_concurrent_multi_src_rename_to_same_dst_with_reader) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_concurrent_multi_src_rename_to_same_dst_with_reader();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_release_delete_serialized_with_rename_to_hidden_name) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_release_delete_serialized_with_rename_to_hidden_name();
}

TEST_F(Ossfs2RandomWriteTest, verify_chained_rename_over_open_dst_hides_each) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_chained_rename_over_open_dst_hides_each();
}

TEST_F(Ossfs2RandomWriteTest, verify_unlink_hidden_file_again_hides_nested) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_unlink_hidden_file_again_hides_nested();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_rename_hidden_file_then_release_deletes_new_name) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_rename_hidden_file_then_release_deletes_new_name();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_release_tolerates_hidden_object_deleted_externally) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_release_tolerates_hidden_object_deleted_externally();
}

TEST_F(Ossfs2RandomWriteTest, verify_ftruncate_after_unlink_hidden) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_ftruncate_after_unlink_hidden();
}

TEST_F(Ossfs2RandomWriteTest, verify_truncate_hidden_name_by_path) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_truncate_hidden_name_by_path();
}

TEST_F(Ossfs2RandomWriteTest, verify_cache_dropped_on_mark_clean) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_cache_dropped_on_mark_clean();
}

TEST_F(Ossfs2RandomWriteTest, verify_page_cache_retained_after_random_write) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.close_to_open = true;
  init(opts);
  verify_page_cache_retained_after_random_write();
}

TEST_F(Ossfs2RandomWriteTest, verify_disk_cache_interaction_with_random_write) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.cache_type = CacheType::kDiskCache;
  init(opts);
  verify_disk_cache_interaction_with_random_write();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_concurrent_rw_with_disk_cache_and_randwrite) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.cache_type = CacheType::kDiskCache;
  init(opts);
  verify_concurrent_rw_with_disk_cache_and_randwrite();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_failed_write_on_dirty_file_keeps_fetched_chunk_clean) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_failed_write_on_dirty_file_keeps_fetched_chunk_clean();
}

TEST_F(Ossfs2RandomWriteTest, verify_get_chunk_fail_on_write_is_retryable) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_get_chunk_fail_on_write_is_retryable();
}

TEST_F(Ossfs2RandomWriteTest, verify_init_multipart_fail_is_retryable) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.upload_buffer_size = 1 * 1024 * 1024;
  // Pin chunk_size so base_part_size stays 1 MiB (align_up would otherwise
  // raise it to the 2 MiB default chunk and reroute the flush to PutObject).
  opts.random_write_chunk_size = 1 * 1024 * 1024;
  init(opts);
  verify_init_multipart_fail_is_retryable();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_complete_multipart_fail_aborts_and_retries) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.upload_buffer_size = 1 * 1024 * 1024;
  // Pin chunk_size so base_part_size stays 1 MiB (align_up would otherwise
  // raise it to the 2 MiB default chunk and reroute the flush to PutObject).
  opts.random_write_chunk_size = 1 * 1024 * 1024;
  init(opts);
  verify_complete_multipart_fail_aborts_and_retries();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_complete_multipart_failure_no_double_abort) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.upload_buffer_size = 1 * 1024 * 1024;
  // Pin chunk_size so base_part_size stays 1 MiB (align_up would otherwise
  // raise it to the 2 MiB default chunk and reroute the flush to PutObject).
  opts.random_write_chunk_size = 1 * 1024 * 1024;
  init(opts);
  verify_complete_multipart_failure_no_double_abort();
}

TEST_F(Ossfs2RandomWriteTest, verify_o_append_offsets_to_eof) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_o_append_offsets_to_eof();
}

TEST_F(Ossfs2RandomWriteTest, verify_dynamic_part_size_enlargement) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.upload_buffer_size = 100 * 1024;
  opts.random_write_chunk_size = 100 * 1024;
  init(opts);
  verify_dynamic_part_size_enlargement();
}

TEST_F(Ossfs2RandomWriteTest, verify_dynamic_part_size_copy_mix) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.upload_buffer_size = 100 * 1024;
  opts.random_write_chunk_size = 100 * 1024;
  init(opts);
  verify_dynamic_part_size_copy_mix();
}

TEST_F(Ossfs2RandomWriteTest,
       verify_getattr_refreshes_remote_size_without_reopen) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.attr_timeout = 0;
  init(opts);
  verify_getattr_refreshes_remote_size_without_reopen();
}

TEST_F(Ossfs2RandomWriteTest, verify_get_on_write_against_emptied_remote) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_get_on_write_against_emptied_remote();
}

TEST_F(Ossfs2RandomWriteTest, verify_read_while_write_clean_chunk_oss_failure) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_read_while_write_clean_chunk_oss_failure();
}

TEST_F(Ossfs2RandomWriteTest, verify_rename_path_refresh_scenarios) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_rename_path_refresh_scenarios();
}

TEST_F(Ossfs2RandomWriteTest, verify_standalone_truncate_open_failure) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  init(opts);
  verify_standalone_truncate_open_failure();
}

TEST_F(Ossfs2RandomWriteTest, verify_flush_efbig_when_base_part_too_large) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.upload_buffer_size = 6ULL * 1024 * 1024 * 1024;
  init(opts);
  verify_flush_efbig_when_base_part_too_large();
}

TEST_F(Ossfs2RandomWriteTest, verify_multipart_refill_and_copy_crc_faults) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.upload_buffer_size = 2 * 1024 * 1024;
  opts.random_write_chunk_size = 1 * 1024 * 1024;
  init(opts);
  verify_multipart_refill_and_copy_crc_faults();
}

TEST_F(Ossfs2RandomWriteTest, verify_max_file_size_limit) {
  INIT_PHOTON();
  OssFsOptions opts;
  opts.temp_dir = test_path_;
  opts.random_write_max_file_size = 8 * 1024 * 1024;
  init(opts);
  verify_max_file_size_limit();
}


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


#pragma once
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <fstream>
#include <thread>

#include "fs/file_writer.h"
#include "fs/random_write_context.h"
#include "test_suite.h"

DECLARE_string(write_file_cache_dir);

class Ossfs2RandomWriteTest : public OssOnlyTestSuite {
 protected:
  void SetUp() override {
    OssOnlyTestSuite::SetUp();
    std::system(("mkdir -p " + FLAGS_write_file_cache_dir).c_str());
  }

  uint64_t crc_of(const std::string &data) {
    return cal_crc64(0, (void *)data.data(), data.size());
  }

  // The ".fuse_hiddenXXX" name hide_inode generates for nodeid at seq
  // (same format as libfuse).
  std::string hidden_name_of(uint64_t nodeid, uint32_t seq) {
    char buf[64];
    snprintf(buf, sizeof(buf), ".fuse_hidden%08x%08x%08x",
             (unsigned int)(nodeid >> 32), (unsigned int)(nodeid & 0xffffffff),
             seq);
    return buf;
  }

  // No ".fuse_hiddenXXX" object may be left behind in the test prefix.
  void expect_no_hidden_objects() {
    auto objects =
        get_list_objects(get_test_osspath(""), FLAGS_oss_bucket_prefix);
    for (const auto &obj : objects) {
      EXPECT_TRUE(obj.find(".fuse_hidden") == std::string::npos)
          << "leftover hidden object: " << obj;
    }
  }

  // Write a small local file used as the source of upload_file decoys.
  std::string make_local_decoy(const std::string &name) {
    std::string path = join_paths(test_path_, name);
    int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
    EXPECT_GE(fd, 0);
    if (fd >= 0) {
      EXPECT_EQ(::write(fd, "d", 1), 1);
      ::close(fd);
    }
    return path;
  }

  // Open a fresh local mirror file at test_path_/<name>.mirror for RW.
  // Removes any leftover from a previous run.
  int open_fresh_mirror(const std::string &name) {
    std::string path = test_path_ + name + ".mirror";
    ::unlink(path.c_str());
    int fd = ::open(path.c_str(), O_RDWR | O_CREAT, 0600);
    EXPECT_GE(fd, 0) << "open mirror " << path << " errno=" << errno;
    return fd;
  }

  // Open an existing local file (e.g. the one previously used as the
  // pre-populated remote source) for RW so subsequent pwrites mirror to it.
  int reopen_mirror(const std::string &path) {
    int fd = ::open(path.c_str(), O_RDWR);
    EXPECT_GE(fd, 0) << "reopen mirror " << path << " errno=" << errno;
    return fd;
  }

  // Mirror-write to both the FS handle and the local fd. Returns whatever
  // write_to_file_handle returned. On positive return, the same number of
  // bytes is written to the mirror; mismatch fails the test.
  ssize_t pwrite_mirror(void *fh, int local_fd, const char *buf, size_t len,
                        off_t off) {
    ssize_t w = write_to_file_handle(fh, buf, len, off);
    if (w > 0) {
      size_t total = 0;
      while (total < static_cast<size_t>(w)) {
        ssize_t r = ::pwrite(local_fd, buf + total,
                             static_cast<size_t>(w) - total, off + total);
        if (r < 0 && errno == EINTR) continue;
        EXPECT_GT(r, 0) << "local pwrite errno=" << errno;
        if (r <= 0) return w;
        total += static_cast<size_t>(r);
      }
    }
    return w;
  }

  // Truncate the mirror to match an O_TRUNC / setattr-truncate on the FS.
  void truncate_mirror(int local_fd, off_t size) {
    EXPECT_EQ(::ftruncate(local_fd, size), 0)
        << "ftruncate mirror errno=" << errno;
  }

  // Compare the OSS object's CRC64 metadata against the local mirror's
  // current on-disk content.
  void assert_remote_matches_local(const std::string &filename, int local_fd) {
    struct stat st;
    ASSERT_EQ(::fstat(local_fd, &st), 0) << "fstat mirror";
    size_t size = static_cast<size_t>(st.st_size);

    std::string content(size, '\0');
    size_t total = 0;
    while (total < size) {
      ssize_t r = ::pread(local_fd, &content[total], size - total, total);
      if (r < 0 && errno == EINTR) continue;
      ASSERT_GT(r, 0) << "pread mirror at " << total;
      total += static_cast<size_t>(r);
    }

    auto meta = get_file_meta(filename, FLAGS_oss_bucket_prefix);
    ASSERT_EQ(std::to_string(size), meta["Content-Length"]) << filename;
    ASSERT_EQ(std::to_string(crc_of(content)), meta["X-Oss-Hash-Crc64ecma"])
        << filename;
  }

  // Write `size` bytes of repeating random 1 MiB blocks through both the FS
  // handle and the mirror fd.
  void write_repeating_data(void *handle, int local_fd, uint64_t size) {
    const size_t kBufSize = 1024 * 1024;
    std::string buf = random_string(kBufSize);
    for (uint64_t off = 0; off < size; off += kBufSize) {
      auto w = pwrite_mirror(handle, local_fd, buf.data(), kBufSize,
                             static_cast<off_t>(off));
      ASSERT_EQ(w, static_cast<ssize_t>(kBufSize));
    }
  }

  // ── Disk space limit tests ──
  uint64_t get_disk_avail_bytes() {
    struct statvfs vfs;
    EXPECT_EQ(::statvfs(test_path_.c_str(), &vfs), 0);
    return static_cast<uint64_t>(vfs.f_bavail) *
           static_cast<uint64_t>(vfs.f_frsize);
  }

  // Global staging disk usage tracked by the fs.
  uint64_t staging_disk_usage() {
    return fs_->staging_disk_usage_.load(std::memory_order_relaxed);
  }

  // On-disk blocks (in bytes) backing a random-write handle's staging file.
  uint64_t staging_fd_disk_bytes(void *handle) {
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    int fd = inode->rw_ctx->staging_fd;
    struct stat st;
    EXPECT_EQ(::fstat(fd, &st), 0);
    return static_cast<uint64_t>(st.st_blocks) * S_BLKSIZE;
  }

  // The staging fd backing a random-write handle.
  int staging_fd_of(void *handle) {
    auto inode =
        static_cast<FileInode *>(get_file_from_handle(handle)->get_inode());
    return inode->rw_ctx->staging_fd;
  }

  void verify_empty_create_flush();
  void verify_flush_put();
  void verify_out_of_order_writes_multipart();
  void verify_sparse_extension_into_hole();
  void verify_partial_write_triggers_get_on_write();
  void verify_full_chunk_overwrite_skips_get();
  void verify_pwrite_spans_chunks();
  void verify_o_trunc();
  void verify_ctx_torn_down_after_release();
  void verify_partial_rewrite_uses_part_copy();
  void verify_repeated_writes_same_chunk();
  void verify_flush_mid_cycle_then_continue();
  void verify_multi_handle_cooperative_write();
  void verify_continuous_fsync_cycles();
  void verify_chunk_straddles_remote_boundary();
  void verify_flush_failure_loses_data_cleanly();
  void verify_multipart_with_hole_parts();
  void verify_multipart_hole_parts_upload_zeros();
  void verify_partial_pwrite_fails_and_retry_succeeds();
  void verify_open_create_failure_no_leak();
  void verify_flush_multipart_error_not_swallowed_by_abort();
  void verify_flush_multipart_copy_failure_propagated();
  void verify_flush_failure_is_retryable();
  void verify_disk_space();
  void verify_disk_budget_throttled_refresh();
  void verify_disk_budget_cross_file_growth();
  void verify_disk_budget_refill_growth_in_window();
  void verify_concurrent_random_writes();
  void verify_concurrent_disk_budget_stale_refresh();
  void verify_read_fresh_after_prefetch_write_cycle();
  void verify_read_while_write_mixed_sources();
  void verify_direct_reader_read_while_write();
  void verify_read_hole_in_clean_chunk_beyond_remote_size();
  void verify_read_hole_in_clean_chunk_straddling_remote_size();
  void verify_truncate_resize_open();
  void verify_truncate_standalone();
  void verify_truncate_shrink_then_rewrite_hole();
  void verify_truncate_to_zero_open_dirty();
  void verify_truncate_open_clean_then_read();
  void verify_truncate_open_clean_then_write();
  void verify_truncate_open_clean_flush_failure_no_crash();
  void verify_flush_releases_staging_and_stays_consistent();
  void verify_flush_failure_multi_writer_keeps_dirty_for_retry();
  void verify_rename_flushes_via_transient_writer();
  void verify_failed_first_write_rolls_back_clean();
  void verify_cache_dropped_on_mark_clean();
  void verify_page_cache_retained_after_random_write();
  void verify_disk_cache_interaction_with_random_write();
  void verify_concurrent_rw_with_disk_cache_and_randwrite(
      std::string_view read_mode = "ONCE", const int file_cnt = 53,
      const int parallel_cnt = 16);
  void verify_truncate_after_rename_uses_new_path();
  void verify_o_trunc_after_rename_uses_new_path();
  void verify_close_to_open_refreshes_remote_size();
  void verify_close_to_open_refreshes_remote_size_shrink();
  void verify_getattr_refreshes_remote_size_without_reopen();
  void verify_get_on_write_against_emptied_remote();
  void verify_short_write_fails_without_marking_dirty();
  void verify_failed_write_on_dirty_file_keeps_fetched_chunk_clean();
  void verify_get_chunk_fail_on_write_is_retryable();
  void verify_init_multipart_fail_is_retryable();
  void verify_complete_multipart_fail_aborts_and_retries();
  void verify_complete_multipart_failure_no_double_abort();
  void verify_o_append_offsets_to_eof();
  void verify_dynamic_part_size_enlargement();
  void verify_dynamic_part_size_copy_mix();
  void verify_unlink_dirty_randwrite_discards_flush();
  void verify_unlink_clean_then_write_no_resurrection();
  void verify_read_write_after_unlink_hidden();
  void verify_unlink_open_multi_handle_last_release_deletes();
  void verify_rename_over_open_dst_hides_dst();
  void verify_hide_conflict_retry_succeeds();
  void verify_hide_conflict_exhausted_returns_ebusy();
  void verify_unlink_closed_file_random_mode_no_hide();
  void verify_unlink_open_default_mode_no_hide();
  void verify_concurrent_unlink_release_no_deadlock();
  void verify_concurrent_rename_unlink_open_dst_no_deadlock();
  void verify_concurrent_multi_src_rename_to_same_dst_with_reader();
  void verify_release_delete_serialized_with_rename_to_hidden_name();
  void verify_chained_rename_over_open_dst_hides_each();
  void verify_unlink_hidden_file_again_hides_nested();
  void verify_rename_hidden_file_then_release_deletes_new_name();
  void verify_release_tolerates_hidden_object_deleted_externally();
  void verify_ftruncate_after_unlink_hidden();
  void verify_truncate_hidden_name_by_path();
  void verify_read_while_write_clean_chunk_oss_failure();
  void verify_rename_path_refresh_scenarios();
  void verify_standalone_truncate_open_failure();
  void verify_flush_efbig_when_base_part_too_large();
  void verify_multipart_refill_and_copy_crc_faults();
  void verify_max_file_size_limit();
};

// Parameterized on file size to cover both flush routes: at most one base
// part takes the single-shot put_object path, more than one takes the
// multipart upload_part path.
class Ossfs2RandomWriteFlushRetryCrcTest
    : public Ossfs2RandomWriteTest,
      public ::testing::WithParamInterface<size_t> {
 protected:
  // A body writer failing mid-transfer after CRC-accumulating some bytes
  // must not corrupt the CRC64: the HTTP-layer retry re-invokes the body
  // writer, which must recompute the CRC from scratch so the verify against
  // the server-side CRC still passes.
  void flush_retry_crc_after_body_writer_partial_fail(
      const std::string &filename, size_t size) {
    uint64_t parent = get_test_dir_parent();
    DEFER(fs_->forget(parent, 1));

    uint64_t nodeid = 0;
    void *handle = nullptr;
    struct stat stbuf;
    int r = create_and_flush(parent, filename.c_str(), CREATE_BASE_FLAGS, 0777,
                             0, 0, 0, &nodeid, &stbuf, &handle);
    ASSERT_EQ(r, 0);
    DEFER(fs_->forget(nodeid, 1));

    // Fully dirty file so every part takes the upload-from-fd path with
    // CRC64 verification.
    int local_fd = open_fresh_mirror(filename);
    DEFER(::close(local_fd));
    write_repeating_data(handle, local_fd, size);

    // Fail exactly one body-writer chunk write; the SDK retry re-sends the
    // whole body.
    g_fault_injector->set_injection(
        FaultInjectionId::FI_Upload_BodyWriter_Partial_Fail,
        FaultInjection(/*run_count=*/1, /*skip_count=*/0));
    r = fsync_file_handle(handle, /*datasync=*/true);
    g_fault_injector->clear_injection(
        FaultInjectionId::FI_Upload_BodyWriter_Partial_Fail);
    ASSERT_EQ(r, 0)
        << "flush must survive a body-writer failure retried by the SDK";

    r = fs_->release(nodeid, get_file_from_handle(handle));
    ASSERT_EQ(r, 0);
    assert_remote_matches_local(filename, local_fd);
  }
};

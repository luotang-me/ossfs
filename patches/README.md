# Upstream `libfuse` Patches & Evolution Notes

## 1. `libfuse-3.18.3-uring-sq-lock.patch` (Backport for `libfuse 3.18.x`)

### Root Cause
In `libfuse 3.18.3` (`lib/fuse_uring.c`), `fuse_uring_thread()` calls
`io_uring_submit_and_wait(&queue->ring, 1)` **without** holding
`queue->ring_lock`. When a FUSE filesystem offloads slow callbacks (e.g.
`ossfs2`'s `FuseUringAsyncPool`) and replies asynchronously from worker threads,
`fuse_uring_commit_sqe()` concurrently acquires `queue->ring_lock` and calls
`io_uring_get_sqe()` + `io_uring_submit()`. Both threads concurrently mutate
`ring.sq.{sqe_head, sqe_tail, ktail}` via `__io_uring_flush_sq()`, tearing the
submission queue ring:

- Kernel `dmesg`: `qid=0 commit_id ... not found` followed by stuck/spinning
  requests under rapid 4 KiB async write workloads.
- Additionally, the `sqe == NULL` error branch in `fuse_uring_commit_sqe()`
  returned `-EIO` without releasing `queue->ring_lock` when `locked == true`.

### Upstream Status (`libfuse/libfuse` Issue #1443 & `3.19.0-rc0`)
- Upstream tracked the identical issue in **`libfuse/libfuse` Issue #1443**
  (*"Should not use io_uring_submit_and_wait to wait cqe in fuse-over-uring
  implementation"*).
- Upstream `libfuse` **`master` (`3.19.0-rc0`, verified at `90ba855`)** merged
  the permanent fix using the same multi-issuer split design (`io_uring_wait_cqe()`
  without `ring_lock` + locked `fuse_uring_submit(queue, 0)`), plus:
  - **`FUSE_CAP_IO_URING_BUFPOOL` (`-o io_uring_bufpool`)**: kernel-managed
    contiguous fixed buffer pool (`FUSE_IO_URING_CMD_ADD_BUFPOOL` +
    `io_uring_register_buffers` / `IORING_URING_CMD_FIXED`) for Linux 7.3+
    (`fuse_uring_select_buffer` / `fuse_uring_recycle_buffer`), eliminating
    per-request page pinning.
  - **`FUSE_CONN_FLAG_SINGLE_ISSUER`**: skips `ring_lock` and enables
    `io_uring_register_ring_fd` when `--fuse_io_uring_async_workers=0`.
  - **`FUSE_CONN_FLAG_NO_INTERRUPT`**: skips global `se->lock` interrupt-list
    tracking on `/dev/fuse` mounts when `--fuse_no_interrupt=true` (enabled by
    default in `--profile=ai-training`).
  - **Graceful `eventfd` + `fuse_uring_drain()` shutdown**: eliminates
    `pthread_cancel` mid-callback `SIGABRT` on unmount.

### When to Apply
- **Using `libfuse 3.18.3`**: apply `patches/libfuse-3.18.3-uring-sq-lock.patch`
  before building `libfuse 3.18.3` and configure `ossfs2` with
  `-DOSSFS_LIBFUSE_PREFIX=/opt/libfuse-3.18`.
- **Using `libfuse >= 3.19.0-rc0` (`master`)**: NO patch required! Build
  `libfuse` with `meson setup build --prefix=/opt/libfuse-3.19 --libdir=lib
  --buildtype=release -Dexamples=false -Dtests=false -Dutils=false
  -Duseroot=false` and configure `ossfs2` with
  `-DOSSFS_LIBFUSE_PREFIX=/opt/libfuse-3.19`.

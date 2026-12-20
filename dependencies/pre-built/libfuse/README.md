# libfuse (master)

`libfuse` is now fetched and built directly from the upstream `libfuse/libfuse`
`master` branch via Meson and Ninja during CMake builds (with `io_uring` enabled
and `FUSE_PASSTHROUGH` / `FUSE_IO_URING` support).

## Overrides

- `-DOSSFS_LIBFUSE_GIT_TAG=<branch|tag|commit>`: pin a specific ref instead of `master`.
- `-DOSSFS_LIBFUSE_UPDATE=ON`: pull latest `OSSFS_LIBFUSE_GIT_TAG` on incremental rebuilds.
- `-DOSSFS_LIBFUSE_PREFIX=/path/to/prefix`: use a pre-installed custom `libfuse3`.

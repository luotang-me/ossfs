# Third-Party Dependencies Source Code

To keep the repository lightweight, open-source dependencies with stable
official GitHub releases are downloaded and MD5-verified automatically during
CMake builds:

- `openssl-3.5.10.tar.gz` (OpenSSL 3.5.10 LTS with `enable-ktls`)
- `PhotonLibOS-v0.10.0-src.tar.gz` (patched with `dependencies/patches/photon_injections.patch`)
- `gflags-2.3.1.tar.gz`
- `googletest-1.18.0.tar.gz`
- `CLI11.hpp` (`v2.7.2`, single-header)
- `libfuse` (`master`, fetched via Git and built with Meson/Ninja + `io_uring`)

Only small archived upstream tarballs without active release hosting
(`libaio-0.3.113.tar.gz`, `cityhash-1.1.1.tar.gz`) remain vendored here.

## Offline / Air-gapped Builds

Place any of the tarballs above into `dependencies/src/` (and `CLI11.hpp` into
`dependencies/pre-built/CLI11/`) — CMake automatically prefers local files when
present, or override `OPENSSL_SOURCE` / `PHOTON_SOURCE` / `GFLAGS_SOURCE` /
`GOOGLETEST_SOURCE` / `CLI11_SOURCE` / `OSSFS_LIBFUSE_PREFIX`.

# PhotonLibOS (Built from Source)

`PhotonLibOS` (`v0.10.0`) is now built directly from
`dependencies/src/PhotonLibOS-v0.10.0-src.tar.gz` during CMake builds against
the resolved OpenSSL (`3.5.10 LTS` with kTLS) and `libaio`, ensuring ABI
consistency across both `x86_64` and `aarch64` without large pre-built static
archives in the repository.

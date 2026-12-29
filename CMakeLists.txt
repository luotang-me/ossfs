cmake_minimum_required(VERSION 3.8)
if(POLICY CMP0097)
  cmake_policy(SET CMP0097 NEW)
endif()

project(ossfs2 VERSION 2.0.11)

list(APPEND CMAKE_MODULE_PATH ${PROJECT_SOURCE_DIR}/cmake)
include(FindPackageHandleStandardArgs)
include(ExternalProject)
include(cmake/build-from-src.cmake)

if (NOT CMAKE_SYSTEM_NAME STREQUAL Linux)
  message(FATAL_ERROR "Only Linux is supported")
endif ()

# Get CPU arch
execute_process(COMMAND uname -m OUTPUT_VARIABLE ARCH OUTPUT_STRIP_TRAILING_WHITESPACE)
if (NOT (${ARCH} STREQUAL x86_64) AND NOT (${ARCH} STREQUAL aarch64))
  message(FATAL_ERROR "Unknown CPU architecture ${ARCH}")
endif ()

option(ENABLE_TESTING "Build testing" OFF)
option(ENABLE_COVERAGE "Build with coverage" OFF)
option(ENABLE_ASAN "Build with address sanitizer" OFF)
option(ENABLE_TSAN "Build with thread sanitizer" OFF)
option(ENABLE_UBSAN "Build with undefined behavior sanitizer" OFF)
option(ENABLE_CCACHE "Use ccache compiler launcher when available" OFF)
option(ENABLE_HARDENING "Enable security hardening compiler/linker flags" ON)
option(ENABLE_LTO "Enable Link-Time Optimization (LTO)" OFF)
option(ENABLE_FUZZERS "Build libFuzzer targets (requires Clang)" OFF)
option(SEPARATE_DEBUG_SYMBOLS "Separate debug symbols" OFF)
option(OSSFS_FAST_DEV_BUILD
  "Fast local dev build (-O1 -g1 on ossfs2_common/ossfs2, shrinks static archive ~4x; disabled on packaging/SEPARATE_DEBUG_SYMBOLS)" OFF)
option(OSSFS_ULTRA_FAST_BUILD
  "Ultra-fast local dev build (-O0 -g0; disabled on packaging/SEPARATE_DEBUG_SYMBOLS/sanitizers)" OFF)
option(OSSFS_COMPACT_DEBUG
  "Use -g1 line-table debug info on RelWithDebInfo release builds (lower compile RAM and binary size; keeps stack trace file:line; disabled on packaging/SEPARATE_DEBUG_SYMBOLS)" OFF)
option(OSSFS_GLIBC_COMPAT_236
  "Wrap glibc 2.38+ __isoc23_* symbols so binaries built on glibc 2.38+ run on glibc 2.36 hosts" OFF)
option(ENABLE_PCH
  "Enable CMake target_precompile_headers for ossfs2_common, ossfs2, and ossfs2-test" OFF)
set(OSSFS_LINKER "auto" CACHE STRING
  "Linker selection: auto (mold > lld > gold > bfd) | mold | lld | gold | bfd")
set(OSSFS_DEPS_CACHE_DIR "$ENV{OSSFS_DEPS_CACHE_DIR}" CACHE PATH
  "Optional local cache directory containing pinned dependency tarballs for offline builds")
set(OSSFS_PREBUILT_DEPS_DIR "" CACHE PATH
  "Optional local directory containing prebuilt third-party dependency prefixes (openssl, photon, gflags, aio, cityhash, googletest, libfuse-master, liburing-install, curl_pfx)")
set(OSSFS_OPENSSL_PREFIX "" CACHE PATH
  "Optional prebuilt static OpenSSL prefix containing include/openssl and lib/lib{ssl,crypto}.a")
set(OSSFS_GFLAGS_PREFIX "" CACHE PATH
  "Optional prebuilt static gflags prefix containing include/gflags and lib/libgflags.a")
set(OSSFS_AIO_PREFIX "" CACHE PATH
  "Optional prebuilt static libaio prefix containing include/libaio.h and lib/libaio.a")
set(OSSFS_CITYHASH_PREFIX "" CACHE PATH
  "Optional prebuilt static cityhash prefix containing include/city.h and lib/libcityhash.a")
set(OSSFS_GTEST_PREFIX "" CACHE PATH
  "Optional prebuilt static GoogleTest prefix containing include/{gtest,gmock} and lib/lib{gtest,gmock}.a")
set(OSSFS_PHOTON_PREFIX "" CACHE PATH
  "Optional prebuilt PhotonLibOS prefix containing include/, lib/libphoton.a, and src/")
set(OSSFS_LIBURING_PREFIX "" CACHE PATH
  "Optional prebuilt liburing prefix paired with OSSFS_LIBFUSE_PREFIX")
set(OSSFS_EXTPROJ_JOBS "0" CACHE STRING
  "Max parallel jobs for ExternalProject sub-builds (0 = auto based on CPU count and host RAM)")
set(OSSFS_HEAVY_COMPILE_JOBS "auto" CACHE STRING
  "Ninja job pool depth for memory-heavy C++ translation units (auto | 0=unlimited | N)")
set(OSSFS_LINK_JOBS "auto" CACHE STRING
  "Ninja job pool depth for heavy executable links (auto | 0=unlimited | N)")
set(OSSFS_TEST_SHARDS "4" CACHE STRING
  "Number of parallel CTest GTest shards (e.g. 4 or 8)")

# P0-3: Auto-detect fastest available concurrent linker (mold > lld > gold > bfd).
set(_OSSFS_LINKER_FLAGS "")
if (NOT ENABLE_LTO)
  set(_OSSFS_WANT_LINKER "${OSSFS_LINKER}")
  if (_OSSFS_WANT_LINKER STREQUAL "auto")
    find_program(_OSSFS_MOLD_BIN mold)
    find_program(_OSSFS_LLD_BIN ld.lld)
    find_program(_OSSFS_GOLD_BIN ld.gold)
    if (_OSSFS_MOLD_BIN)
      set(_OSSFS_WANT_LINKER "mold")
    elseif (_OSSFS_LLD_BIN)
      set(_OSSFS_WANT_LINKER "lld")
    elseif (_OSSFS_GOLD_BIN)
      set(_OSSFS_WANT_LINKER "gold")
    else()
      set(_OSSFS_WANT_LINKER "bfd")
    endif()
  endif()
  if (_OSSFS_WANT_LINKER STREQUAL "mold")
    set(_OSSFS_LINKER_FLAGS "-fuse-ld=mold")
  elseif (_OSSFS_WANT_LINKER STREQUAL "lld")
    set(_OSSFS_LINKER_FLAGS "-fuse-ld=lld")
  elseif (_OSSFS_WANT_LINKER STREQUAL "gold")
    set(_OSSFS_LINKER_FLAGS "-fuse-ld=gold -Wl,--threads")
  endif()
  if (_OSSFS_LINKER_FLAGS)
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} ${_OSSFS_LINKER_FLAGS}")
    set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} ${_OSSFS_LINKER_FLAGS}")
    message(STATUS "OSSFS_LINKER=${OSSFS_LINKER} -> using ${_OSSFS_LINKER_FLAGS}")
  endif()
endif()

# P31 + P0-2: Optional ccache launcher + bounded ExternalProject parallelism (up to 32)
set(_OSSFS_CCACHE_CMAKE_ARGS)
if (ENABLE_CCACHE)
  find_program(_CCACHE_PROG ccache)
  if (_CCACHE_PROG)
    set(CMAKE_C_COMPILER_LAUNCHER "${_CCACHE_PROG}")
    set(CMAKE_CXX_COMPILER_LAUNCHER "${_CCACHE_PROG}")
    list(APPEND _OSSFS_CCACHE_CMAKE_ARGS
      "-DCMAKE_C_COMPILER_LAUNCHER=${_CCACHE_PROG}"
      "-DCMAKE_CXX_COMPILER_LAUNCHER=${_CCACHE_PROG}")
    message(STATUS "ENABLE_CCACHE=ON: using ${_CCACHE_PROG}")
  else()
    message(WARNING "ENABLE_CCACHE=ON but ccache executable was not found")
  endif()
endif()
include(ProcessorCount)
ProcessorCount(_OSSFS_NPROC)
if (NOT _OSSFS_NPROC OR _OSSFS_NPROC LESS 1)
  set(_OSSFS_NPROC 4)
endif()

# Detect host physical RAM (MiB) from /proc/meminfo so low-RAM hosts (<=10 GiB)
# do not thrash swap by compiling multiple multi-GiB translation units or
# linking multiple large binaries concurrently.
set(_OSSFS_MEM_MIB 32768)
if (EXISTS "/proc/meminfo")
  file(STRINGS "/proc/meminfo" _ossfs_meminfo_lines REGEX "^MemTotal:[ \t]+[0-9]+[ \t]+kB$")
  if (_ossfs_meminfo_lines)
    list(GET _ossfs_meminfo_lines 0 _ossfs_memtotal_line)
    if (_ossfs_memtotal_line MATCHES "^MemTotal:[ \t]+([0-9]+)[ \t]+kB$")
      math(EXPR _OSSFS_MEM_MIB "${CMAKE_MATCH_1} / 1024")
    endif()
  endif()
endif()

if (OSSFS_EXTPROJ_JOBS AND NOT OSSFS_EXTPROJ_JOBS STREQUAL "0")
  set(_OSSFS_EXTPROJ_JOBS "${OSSFS_EXTPROJ_JOBS}")
else()
  if (_OSSFS_NPROC GREATER 32)
    set(_OSSFS_EXTPROJ_JOBS 32)
  else()
    set(_OSSFS_EXTPROJ_JOBS ${_OSSFS_NPROC})
  endif()
  if (_OSSFS_MEM_MIB LESS_EQUAL 10240 AND _OSSFS_EXTPROJ_JOBS GREATER 2)
    set(_OSSFS_EXTPROJ_JOBS 2)
  elseif (_OSSFS_MEM_MIB LESS_EQUAL 16384 AND _OSSFS_EXTPROJ_JOBS GREATER 4)
    set(_OSSFS_EXTPROJ_JOBS 4)
  endif()
endif()

set(_OSSFS_HEAVY_POOL_DEPTH 0)
if (OSSFS_HEAVY_COMPILE_JOBS STREQUAL "auto")
  if (_OSSFS_MEM_MIB LESS_EQUAL 10240)
    set(_OSSFS_HEAVY_POOL_DEPTH 1)
  elseif (_OSSFS_MEM_MIB LESS_EQUAL 20480)
    set(_OSSFS_HEAVY_POOL_DEPTH 2)
  elseif (_OSSFS_MEM_MIB LESS_EQUAL 32768)
    set(_OSSFS_HEAVY_POOL_DEPTH 4)
  endif()
elseif (OSSFS_HEAVY_COMPILE_JOBS MATCHES "^[0-9]+$")
  set(_OSSFS_HEAVY_POOL_DEPTH "${OSSFS_HEAVY_COMPILE_JOBS}")
endif()

set(_OSSFS_LINK_POOL_DEPTH 0)
if (OSSFS_LINK_JOBS STREQUAL "auto")
  if (_OSSFS_MEM_MIB LESS_EQUAL 16384)
    set(_OSSFS_LINK_POOL_DEPTH 1)
  elseif (_OSSFS_MEM_MIB LESS_EQUAL 32768)
    set(_OSSFS_LINK_POOL_DEPTH 2)
  endif()
elseif (OSSFS_LINK_JOBS MATCHES "^[0-9]+$")
  set(_OSSFS_LINK_POOL_DEPTH "${OSSFS_LINK_JOBS}")
endif()

set(_OSSFS_USE_HEAVY_POOL FALSE)
set(_OSSFS_USE_LINK_POOL FALSE)
if (CMAKE_GENERATOR STREQUAL "Ninja")
  if (_OSSFS_HEAVY_POOL_DEPTH GREATER 0)
    set_property(GLOBAL APPEND PROPERTY JOB_POOLS "heavy_compile=${_OSSFS_HEAVY_POOL_DEPTH}")
    set(_OSSFS_USE_HEAVY_POOL TRUE)
  endif()
  if (_OSSFS_LINK_POOL_DEPTH GREATER 0)
    set_property(GLOBAL APPEND PROPERTY JOB_POOLS "link_pool=${_OSSFS_LINK_POOL_DEPTH}")
    set(_OSSFS_USE_LINK_POOL TRUE)
  endif()
endif()
message(STATUS
  "Host resources: ${_OSSFS_NPROC} CPUs, ~${_OSSFS_MEM_MIB} MiB RAM -> extproj_jobs=${_OSSFS_EXTPROJ_JOBS}, heavy_compile_pool=${_OSSFS_HEAVY_POOL_DEPTH}, link_pool=${_OSSFS_LINK_POOL_DEPTH}")

if (NOT CMAKE_CXX_COMPILER_VERSION VERSION_GREATER_EQUAL 9)
  message(FATAL_ERROR "need gcc version >= 9.0" )
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_CXX_FLAGS_DEBUG "-O0 -g")
set(CMAKE_CXX_FLAGS_RELEASE "-O2 -DNDEBUG")
set(CMAKE_CXX_FLAGS_RELWITHDEBINFO "-O2 -DNDEBUG -g")
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_BUILD_RPATH_USE_ORIGIN ON)

# P31: Single-TU version metadata generation (eliminates global
# -DOSSFS_COMMIT_ID / -DOSSFS_BUILD_TIME rebuild storms and gracefully handles
# source tarballs without `.git`).
set(OSSFS_VERSION_ID ${PROJECT_VERSION})
set(_OSSFS_BUILD_VERSION_CPP "${CMAKE_BINARY_DIR}/build_version_generated.cpp")
execute_process(
  COMMAND ${CMAKE_COMMAND}
    -DSOURCE_DIR=${CMAKE_SOURCE_DIR}
    -DVERSION_ID=${OSSFS_VERSION_ID}
    -DOUTPUT_CPP=${_OSSFS_BUILD_VERSION_CPP}
    -P ${CMAKE_SOURCE_DIR}/cmake/build_version.cmake
)
add_custom_target(ossfs_build_version_gen
  COMMAND ${CMAKE_COMMAND}
    -DSOURCE_DIR=${CMAKE_SOURCE_DIR}
    -DVERSION_ID=${OSSFS_VERSION_ID}
    -DOUTPUT_CPP=${_OSSFS_BUILD_VERSION_CPP}
    -P ${CMAKE_SOURCE_DIR}/cmake/build_version.cmake
  BYPRODUCTS ${_OSSFS_BUILD_VERSION_CPP}
  COMMENT "Checking build_version_generated.cpp"
)
set(OSSFS_COMMIT_ID "unknown")
if (EXISTS "${CMAKE_SOURCE_DIR}/.git")
  execute_process(
    COMMAND git -c safe.directory=${CMAKE_SOURCE_DIR} log --format=%H -n1
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    OUTPUT_VARIABLE _ossfs_git_sha
    RESULT_VARIABLE _ossfs_git_rc
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
  )
  if (_ossfs_git_rc EQUAL 0 AND NOT "${_ossfs_git_sha}" STREQUAL "")
    set(OSSFS_COMMIT_ID "${_ossfs_git_sha}")
  endif()
endif()

add_definitions("-D_FILE_OFFSET_BITS=64")

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -ffunction-sections -fdata-sections")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Werror -Wno-error=unused-result -ffunction-sections -fdata-sections")
if (${ARCH} STREQUAL x86_64)
  set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -msse4.2 -mpclmul")
endif ()

if (ENABLE_ASAN AND ENABLE_TSAN)
  message(FATAL_ERROR "ENABLE_ASAN and ENABLE_TSAN are mutually exclusive")
endif()

if (ENABLE_TESTING AND ENABLE_COVERAGE)
  set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fprofile-arcs -ftest-coverage -g")
  set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fprofile-arcs -ftest-coverage -g")
  set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fprofile-arcs -ftest-coverage -g")
  set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -fprofile-arcs -ftest-coverage -g")
endif()

set(_PHOTON_EXTRA_CXX_FLAGS "-Wno-unused-value")
if (ENABLE_ASAN)
  set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address -fno-omit-frame-pointer")
  set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=address -fno-omit-frame-pointer")
  set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -lasan")
  set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -lasan")
endif ()
if (ENABLE_TSAN)
  set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=thread -fno-omit-frame-pointer")
  set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=thread -fno-omit-frame-pointer")
  set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=thread")
  set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -fsanitize=thread")
  set(_PHOTON_EXTRA_CXX_FLAGS "${_PHOTON_EXTRA_CXX_FLAGS} -fsanitize=thread -fno-omit-frame-pointer")
endif ()
if (ENABLE_UBSAN)
  set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=undefined -fno-sanitize-recover=all -fno-omit-frame-pointer")
  set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=undefined -fno-sanitize-recover=all -fno-omit-frame-pointer")
  set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=undefined")
  set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -fsanitize=undefined")
  # Third-party PhotonLibOS crc.cpp (ARM64 load_small) & headers.h perform
  # intentional unaligned loads; keep full alignment UBSan on all ossfs2 TUs.
  set(_PHOTON_EXTRA_CXX_FLAGS "${_PHOTON_EXTRA_CXX_FLAGS} -fsanitize=undefined -fno-sanitize=alignment -fno-sanitize-recover=all")
endif ()

set(_OSSFS_STDLIB_LINK_FLAGS -static-libgcc -static-libstdc++)
if (ENABLE_TSAN)
  # TSan intercepts dynamic libstdc++ synchronization primitives cleanly;
  # static libstdc++ under TSan causes false positives / linker conflicts.
  set(_OSSFS_STDLIB_LINK_FLAGS "")
endif()

# Set default build type to Release
if (NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif ()

option(OSSFS_USE_SYSTEM_OPENSSL
  "Use system shared OpenSSL instead of bundled OpenSSL 3.5.10 LTS (with kTLS)" OFF)
set(OSSFS_LIBFUSE_PREFIX "" CACHE PATH
  "Optional custom libfuse3 installation prefix (overrides default libfuse master build)")
set(OSSFS_CURL_PREFIX "" CACHE PATH
  "Optional custom libcurl installation prefix (e.g. HTTP/3-enabled /opt/curl-h3)")

# Resolve optional prebuilt dependency prefixes from OSSFS_PREBUILT_DEPS_DIR
# before add_subdirectory(dependencies) so libfuse/liburing can also be skipped.
set(_OSSFS_PREBUILT_STATIC_SAFE TRUE)
if (ENABLE_ASAN OR ENABLE_TSAN OR ENABLE_UBSAN OR ENABLE_COVERAGE OR ENABLE_LTO OR CMAKE_BUILD_TYPE STREQUAL "Debug")
  set(_OSSFS_PREBUILT_STATIC_SAFE FALSE)
endif()

if (OSSFS_PREBUILT_DEPS_DIR AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}")
  ossfs_guard_cached_dir("OSSFS_PREBUILT_DEPS_DIR" "${OSSFS_PREBUILT_DEPS_DIR}" "" "${CMAKE_BINARY_DIR}")
  # Optional ABI stamp guard: avoid reusing static archives across arch or GCC major upgrades.
  set(_OSSFS_PREBUILT_ABI_OK TRUE)
  set(_OSSFS_PREBUILT_STAMP "${OSSFS_PREBUILT_DEPS_DIR}/.abi_stamp")
  if (EXISTS "${_OSSFS_PREBUILT_STAMP}")
    file(STRINGS "${_OSSFS_PREBUILT_STAMP}" _ossfs_stamp_lines)
    set(_stamp_arch "")
    set(_stamp_cxx_major "")
    foreach(_sline IN LISTS _ossfs_stamp_lines)
      if (_sline MATCHES "^arch=(.+)$")
        set(_stamp_arch "${CMAKE_MATCH_1}")
      elseif (_sline MATCHES "^cxx_major=([0-9]+)$")
        set(_stamp_cxx_major "${CMAKE_MATCH_1}")
      endif()
    endforeach()
    string(REGEX MATCH "^[0-9]+" _ossfs_cxx_major "${CMAKE_CXX_COMPILER_VERSION}")
    if (_stamp_arch AND NOT _stamp_arch STREQUAL "${ARCH}")
      message(WARNING
        "Ignoring static prebuilt deps in ${OSSFS_PREBUILT_DEPS_DIR}: arch mismatch (${_stamp_arch} vs ${ARCH})")
      set(_OSSFS_PREBUILT_ABI_OK FALSE)
    elseif (_stamp_cxx_major AND _ossfs_cxx_major AND NOT _stamp_cxx_major STREQUAL "${_ossfs_cxx_major}")
      message(WARNING
        "Ignoring static prebuilt deps in ${OSSFS_PREBUILT_DEPS_DIR}: compiler major mismatch (gcc ${_stamp_cxx_major} vs ${_ossfs_cxx_major})")
      set(_OSSFS_PREBUILT_ABI_OK FALSE)
    endif()
  endif()

  if (NOT OSSFS_LIBFUSE_PREFIX AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/libfuse-master/include/fuse3/fuse_lowlevel.h")
    set(OSSFS_LIBFUSE_PREFIX "${OSSFS_PREBUILT_DEPS_DIR}/libfuse-master")
  endif()
  if (NOT OSSFS_LIBURING_PREFIX AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/liburing-install/lib")
    set(OSSFS_LIBURING_PREFIX "${OSSFS_PREBUILT_DEPS_DIR}/liburing-install")
  endif()
  if (NOT OSSFS_CURL_PREFIX AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/curl_pfx/include/curl/curl.h")
    set(OSSFS_CURL_PREFIX "${OSSFS_PREBUILT_DEPS_DIR}/curl_pfx")
  endif()

  if (_OSSFS_PREBUILT_STATIC_SAFE AND _OSSFS_PREBUILT_ABI_OK)
    if (NOT OSSFS_OPENSSL_PREFIX AND NOT OSSFS_USE_SYSTEM_OPENSSL
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/openssl/lib/libssl.a"
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/openssl/lib/libcrypto.a"
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/openssl/include/openssl/ssl.h")
      set(OSSFS_OPENSSL_PREFIX "${OSSFS_PREBUILT_DEPS_DIR}/openssl")
    endif()
    if (NOT OSSFS_GFLAGS_PREFIX
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/gflags/lib/libgflags.a"
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/gflags/include/gflags/gflags.h")
      set(OSSFS_GFLAGS_PREFIX "${OSSFS_PREBUILT_DEPS_DIR}/gflags")
    endif()
    if (NOT OSSFS_AIO_PREFIX
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/aio/lib/libaio.a"
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/aio/include/libaio.h")
      set(OSSFS_AIO_PREFIX "${OSSFS_PREBUILT_DEPS_DIR}/aio")
    endif()
    if (NOT OSSFS_CITYHASH_PREFIX
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/cityhash/lib/libcityhash.a"
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/cityhash/include/city.h")
      set(OSSFS_CITYHASH_PREFIX "${OSSFS_PREBUILT_DEPS_DIR}/cityhash")
    endif()
    if (ENABLE_TESTING AND NOT OSSFS_GTEST_PREFIX
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/googletest/lib/libgtest.a"
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/googletest/lib/libgmock.a"
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/googletest/include/gtest/gtest.h")
      set(OSSFS_GTEST_PREFIX "${OSSFS_PREBUILT_DEPS_DIR}/googletest")
    endif()
    if (NOT OSSFS_PHOTON_PREFIX
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/photon/lib/libphoton.a"
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/photon/include/photon/photon.h"
        AND EXISTS "${OSSFS_PREBUILT_DEPS_DIR}/photon/src/ecosystem/oss.cpp")
      set(OSSFS_PHOTON_PREFIX "${OSSFS_PREBUILT_DEPS_DIR}/photon")
    endif()
  endif()
endif()

add_subdirectory(dependencies)

set(DEPS_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/dependencies/src")

# P48-4: Guard offline cache and vendored source roots against symlinks or
# build-directory path overlap before resolving dependency URLs.
if (OSSFS_DEPS_CACHE_DIR AND EXISTS "${OSSFS_DEPS_CACHE_DIR}")
  ossfs_guard_cached_dir("OSSFS_DEPS_CACHE_DIR" "${OSSFS_DEPS_CACHE_DIR}" "" "${CMAKE_BINARY_DIR}")
endif()
if (EXISTS "${DEPS_SOURCE_DIR}")
  ossfs_guard_cached_dir("DEPS_SOURCE_DIR" "${DEPS_SOURCE_DIR}" "${CMAKE_SOURCE_DIR}" "${CMAKE_BINARY_DIR}")
endif()

# P0-2: Prefer pre-populated local tarballs in OSSFS_DEPS_CACHE_DIR, then
# dependencies/src/ (air-gapped/offline builds), else fetch pinned upstream URL.
function(ossfs_default_dep_url out_var local_name remote_url)
  if (OSSFS_DEPS_CACHE_DIR AND EXISTS "${OSSFS_DEPS_CACHE_DIR}/${local_name}")
    set(${out_var} "file://${OSSFS_DEPS_CACHE_DIR}/${local_name}" PARENT_SCOPE)
  elseif (EXISTS "${DEPS_SOURCE_DIR}/${local_name}")
    set(${out_var} "file://${DEPS_SOURCE_DIR}/${local_name}" PARENT_SCOPE)
  else()
    set(${out_var} "${remote_url}" PARENT_SCOPE)
  endif()
endfunction()

ossfs_default_dep_url(_GFLAGS_DEFAULT_URL "gflags-2.3.1.tar.gz"
  "https://github.com/gflags/gflags/archive/refs/tags/v2.3.1.tar.gz")
ossfs_default_dep_url(_GOOGLETEST_DEFAULT_URL "googletest-1.18.0.tar.gz"
  "https://github.com/google/googletest/releases/download/v1.18.0/googletest-1.18.0.tar.gz")
ossfs_default_dep_url(_OPENSSL_DEFAULT_URL "openssl-3.5.10.tar.gz"
  "https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz")
ossfs_default_dep_url(_PHOTON_DEFAULT_URL "PhotonLibOS-${PHOTONLIBOS_REF}-src.tar.gz"
  "https://github.com/alibaba/PhotonLibOS/archive/refs/tags/${PHOTONLIBOS_REF}.tar.gz")

set(GFLAGS_SOURCE "${_GFLAGS_DEFAULT_URL}" CACHE STRING "")
set(GOOGLETEST_SOURCE "${_GOOGLETEST_DEFAULT_URL}" CACHE STRING "")
set(OPENSSL_SOURCE "${_OPENSSL_DEFAULT_URL}" CACHE STRING "")
set(PHOTON_SOURCE "${_PHOTON_DEFAULT_URL}" CACHE STRING "")
set(AIO_SOURCE "file://${DEPS_SOURCE_DIR}/libaio-0.3.113.tar.gz" CACHE STRING "")
set(CITYHASH_SOURCE "file://${DEPS_SOURCE_DIR}/cityhash-1.1.1.tar.gz" CACHE STRING "")

set(PATCH_FILE "${CMAKE_SOURCE_DIR}/dependencies/patches/photon_injections.patch")
set(PHOTON_PATCHED_SRC_DIR "${CMAKE_BINARY_DIR}/PhotonLibOS-patched")

set(deps openssl gflags aio cityhash)
if (ENABLE_TESTING)
  list(APPEND deps googletest)
endif ()

if (OSSFS_USE_SYSTEM_OPENSSL)
  set(OPENSSL_SOURCE "")
endif ()

FOREACH (dep ${deps})
  string(TOUPPER ${dep} DEP)
  set(_prebuilt_handled FALSE)
  if (dep STREQUAL "openssl" AND OSSFS_OPENSSL_PREFIX AND NOT OSSFS_USE_SYSTEM_OPENSSL)
    ossfs_guard_cached_dir("OSSFS_OPENSSL_PREFIX" "${OSSFS_OPENSSL_PREFIX}" "" "${CMAKE_BINARY_DIR}")
    if (NOT EXISTS "${OSSFS_OPENSSL_PREFIX}/include/openssl/ssl.h"
        OR NOT EXISTS "${OSSFS_OPENSSL_PREFIX}/lib/libssl.a"
        OR NOT EXISTS "${OSSFS_OPENSSL_PREFIX}/lib/libcrypto.a")
      message(FATAL_ERROR "OSSFS_OPENSSL_PREFIX=${OSSFS_OPENSSL_PREFIX} is missing include/openssl/ssl.h or lib/lib{ssl,crypto}.a")
    endif()
    set(OPENSSL_ROOT_DIR "${OSSFS_OPENSSL_PREFIX}")
    set(OPENSSL_INCLUDE_DIRS "${OSSFS_OPENSSL_PREFIX}/include")
    set(OPENSSL_SSL_LIBRARY "${OSSFS_OPENSSL_PREFIX}/lib/libssl.a")
    set(OPENSSL_CRYPTO_LIBRARY "${OSSFS_OPENSSL_PREFIX}/lib/libcrypto.a")
    set(OPENSSL_LIBRARIES "${OPENSSL_SSL_LIBRARY}" "${OPENSSL_CRYPTO_LIBRARY}")
    message(STATUS "Using prebuilt openssl from OSSFS_OPENSSL_PREFIX=${OSSFS_OPENSSL_PREFIX}")
    set(_prebuilt_handled TRUE)
  elseif (dep STREQUAL "gflags" AND OSSFS_GFLAGS_PREFIX)
    ossfs_guard_cached_dir("OSSFS_GFLAGS_PREFIX" "${OSSFS_GFLAGS_PREFIX}" "" "${CMAKE_BINARY_DIR}")
    set(_gflags_lib "${OSSFS_GFLAGS_PREFIX}/lib/libgflags.a")
    if (CMAKE_BUILD_TYPE STREQUAL "Debug" AND EXISTS "${OSSFS_GFLAGS_PREFIX}/lib/libgflags_debug.a")
      set(_gflags_lib "${OSSFS_GFLAGS_PREFIX}/lib/libgflags_debug.a")
    endif()
    if (NOT EXISTS "${OSSFS_GFLAGS_PREFIX}/include/gflags/gflags.h" OR NOT EXISTS "${_gflags_lib}")
      message(FATAL_ERROR "OSSFS_GFLAGS_PREFIX=${OSSFS_GFLAGS_PREFIX} is missing include/gflags/gflags.h or ${_gflags_lib}")
    endif()
    set(GFLAGS_INCLUDE_DIRS "${OSSFS_GFLAGS_PREFIX}/include")
    set(GFLAGS_LIBRARIES "${_gflags_lib}")
    message(STATUS "Using prebuilt gflags from OSSFS_GFLAGS_PREFIX=${OSSFS_GFLAGS_PREFIX}")
    set(_prebuilt_handled TRUE)
  elseif (dep STREQUAL "aio" AND OSSFS_AIO_PREFIX)
    ossfs_guard_cached_dir("OSSFS_AIO_PREFIX" "${OSSFS_AIO_PREFIX}" "" "${CMAKE_BINARY_DIR}")
    if (NOT EXISTS "${OSSFS_AIO_PREFIX}/include/libaio.h" OR NOT EXISTS "${OSSFS_AIO_PREFIX}/lib/libaio.a")
      message(FATAL_ERROR "OSSFS_AIO_PREFIX=${OSSFS_AIO_PREFIX} is missing include/libaio.h or lib/libaio.a")
    endif()
    set(AIO_INCLUDE_DIRS "${OSSFS_AIO_PREFIX}/include")
    set(AIO_LIBRARIES "${OSSFS_AIO_PREFIX}/lib/libaio.a")
    message(STATUS "Using prebuilt aio from OSSFS_AIO_PREFIX=${OSSFS_AIO_PREFIX}")
    set(_prebuilt_handled TRUE)
  elseif (dep STREQUAL "cityhash" AND OSSFS_CITYHASH_PREFIX)
    ossfs_guard_cached_dir("OSSFS_CITYHASH_PREFIX" "${OSSFS_CITYHASH_PREFIX}" "" "${CMAKE_BINARY_DIR}")
    if (NOT EXISTS "${OSSFS_CITYHASH_PREFIX}/include/city.h" OR NOT EXISTS "${OSSFS_CITYHASH_PREFIX}/lib/libcityhash.a")
      message(FATAL_ERROR "OSSFS_CITYHASH_PREFIX=${OSSFS_CITYHASH_PREFIX} is missing include/city.h or lib/libcityhash.a")
    endif()
    set(CITYHASH_INCLUDE_DIRS "${OSSFS_CITYHASH_PREFIX}/include")
    set(CITYHASH_LIBRARIES "${OSSFS_CITYHASH_PREFIX}/lib/libcityhash.a")
    message(STATUS "Using prebuilt cityhash from OSSFS_CITYHASH_PREFIX=${OSSFS_CITYHASH_PREFIX}")
    set(_prebuilt_handled TRUE)
  elseif (dep STREQUAL "googletest" AND OSSFS_GTEST_PREFIX)
    ossfs_guard_cached_dir("OSSFS_GTEST_PREFIX" "${OSSFS_GTEST_PREFIX}" "" "${CMAKE_BINARY_DIR}")
    if (NOT EXISTS "${OSSFS_GTEST_PREFIX}/include/gtest/gtest.h"
        OR NOT EXISTS "${OSSFS_GTEST_PREFIX}/include/gmock/gmock.h"
        OR NOT EXISTS "${OSSFS_GTEST_PREFIX}/lib/libgtest.a"
        OR NOT EXISTS "${OSSFS_GTEST_PREFIX}/lib/libgmock.a")
      message(FATAL_ERROR "OSSFS_GTEST_PREFIX=${OSSFS_GTEST_PREFIX} is missing include/{gtest,gmock} or lib/lib{gtest,gmock}.a")
    endif()
    set(GOOGLETEST_INCLUDE_DIRS "${OSSFS_GTEST_PREFIX}/include")
    set(GOOGLETEST_LIBRARIES "${OSSFS_GTEST_PREFIX}/lib/libgmock.a" "${OSSFS_GTEST_PREFIX}/lib/libgtest.a")
    message(STATUS "Using prebuilt googletest from OSSFS_GTEST_PREFIX=${OSSFS_GTEST_PREFIX}")
    set(_prebuilt_handled TRUE)
  endif()

  if (_prebuilt_handled)
    continue()
  endif()

  set(source_url "${${DEP}_SOURCE}")
  if (NOT source_url STREQUAL "")
    message(STATUS "Will build ${dep} from source")
    message(STATUS "    URL: ${source_url}")
    build_from_src(dep)
  else ()
    message(STATUS "Will find ${dep}")
    find_package(${dep} REQUIRED)
  endif ()
endforeach ()

# Build or reuse PhotonLibOS v0.10.0 against the exact resolved OpenSSL and
# libaio so both x86_64 and aarch64 share a consistent OpenSSL 3.5+ ABI.
set(PHOTON_HTTP_ALIGN_PATCH "${CMAKE_SOURCE_DIR}/dependencies/patches/photon_http_server_align.patch")
set(_OSSFS_USE_PREBUILT_PHOTON FALSE)
if (OSSFS_PHOTON_PREFIX)
  ossfs_guard_cached_dir("OSSFS_PHOTON_PREFIX" "${OSSFS_PHOTON_PREFIX}" "" "${CMAKE_BINARY_DIR}")
  set(_photon_prebuilt_ok TRUE)
  if (NOT EXISTS "${OSSFS_PHOTON_PREFIX}/include/photon/photon.h"
      OR NOT EXISTS "${OSSFS_PHOTON_PREFIX}/lib/libphoton.a"
      OR NOT EXISTS "${OSSFS_PHOTON_PREFIX}/src/ecosystem/oss.cpp")
    message(WARNING "OSSFS_PHOTON_PREFIX=${OSSFS_PHOTON_PREFIX} is incomplete; falling back to building PhotonLibOS from source")
    set(_photon_prebuilt_ok FALSE)
  endif()
  if (_photon_prebuilt_ok AND EXISTS "${OSSFS_PHOTON_PREFIX}/version.txt")
    file(STRINGS "${OSSFS_PHOTON_PREFIX}/version.txt" _photon_ver_lines LIMIT_COUNT 1)
    list(GET _photon_ver_lines 0 _photon_ver)
    string(STRIP "${_photon_ver}" _photon_ver)
    if (NOT _photon_ver STREQUAL "${PHOTONLIBOS_REF}")
      message(WARNING "Prebuilt PhotonLibOS version (${_photon_ver}) != ${PHOTONLIBOS_REF}; rebuilding from source")
      set(_photon_prebuilt_ok FALSE)
    endif()
  endif()
  if (_photon_prebuilt_ok AND EXISTS "${OSSFS_PHOTON_PREFIX}/http_align_patch.sha256" AND EXISTS "${PHOTON_HTTP_ALIGN_PATCH}")
    file(STRINGS "${OSSFS_PHOTON_PREFIX}/http_align_patch.sha256" _photon_patch_lines LIMIT_COUNT 1)
    list(GET _photon_patch_lines 0 _photon_saved_sha)
    string(STRIP "${_photon_saved_sha}" _photon_saved_sha)
    file(SHA256 "${PHOTON_HTTP_ALIGN_PATCH}" _photon_cur_sha)
    if (NOT _photon_saved_sha STREQUAL "${_photon_cur_sha}")
      message(WARNING "photon_http_server_align.patch changed since prebuilt PhotonLibOS was seeded; rebuilding from source")
      set(_photon_prebuilt_ok FALSE)
    endif()
  endif()
  if (_photon_prebuilt_ok)
    set(_OSSFS_USE_PREBUILT_PHOTON TRUE)
  endif()
endif()

if (_OSSFS_USE_PREBUILT_PHOTON)
  add_custom_target(PhotonLibOS)
  add_custom_command(
    OUTPUT ${PHOTON_PATCHED_SRC_DIR}/ecosystem/oss_patched.cpp
           ${PHOTON_PATCHED_SRC_DIR}/net/security-context/tls-stream.cpp
           ${PHOTON_PATCHED_SRC_DIR}/.patched
    COMMAND ${CMAKE_COMMAND} -E remove_directory ${PHOTON_PATCHED_SRC_DIR}
    COMMAND cp -a ${OSSFS_PHOTON_PREFIX}/src ${PHOTON_PATCHED_SRC_DIR}
    COMMAND patch -p1 -d ${PHOTON_PATCHED_SRC_DIR} < ${PATCH_FILE}
    COMMAND ${CMAKE_COMMAND} -E touch ${PHOTON_PATCHED_SRC_DIR}/.patched
    DEPENDS ${PATCH_FILE}
    COMMENT "Copying prebuilt PhotonLibOS source and applying photon_injections.patch..."
  )
  add_custom_target(photon_patched
    DEPENDS ${PHOTON_PATCHED_SRC_DIR}/.patched
  )
  set(PHOTONLIBOS_INCLUDE_DIRS "${OSSFS_PHOTON_PREFIX}/include")
  set(PHOTONLIBOS_LIBRARIES "${OSSFS_PHOTON_PREFIX}/lib/libphoton.a")
  message(STATUS "Using prebuilt PhotonLibOS (${PHOTONLIBOS_REF}) from OSSFS_PHOTON_PREFIX=${OSSFS_PHOTON_PREFIX}")
else()
  if (DEFINED OPENSSL_SSL_LIBRARY AND DEFINED OPENSSL_CRYPTO_LIBRARY)
    set(_PHOTON_OPENSSL_SSL_LIB "${OPENSSL_SSL_LIBRARY}")
    set(_PHOTON_OPENSSL_CRYPTO_LIB "${OPENSSL_CRYPTO_LIBRARY}")
  else()
    list(GET OPENSSL_LIBRARIES 0 _PHOTON_OPENSSL_SSL_LIB)
    list(GET OPENSSL_LIBRARIES 1 _PHOTON_OPENSSL_CRYPTO_LIB)
  endif()

  set(PHOTON_SRC_BUILD_DIR "${CMAKE_BINARY_DIR}/PhotonLibOS-${PHOTONLIBOS_REF}-build")
  set(_PHOTON_DEPS)
  if (TARGET openssl)
    list(APPEND _PHOTON_DEPS openssl)
  endif()
  if (TARGET aio)
    list(APPEND _PHOTON_DEPS aio)
  endif()

  set(_PHOTON_BUILD_TYPE "${CMAKE_BUILD_TYPE}")
  if (ENABLE_ASAN)
    # PhotonLibOS v0.10.0 enforces CMAKE_BUILD_TYPE=Debug when PHOTON_BUILD_WITH_ASAN=ON.
    set(_PHOTON_BUILD_TYPE "Debug")
  endif()

  ossfs_guard_local_source_path("PhotonLibOS" "${PHOTON_SOURCE}" "${PHOTON_SRC_BUILD_DIR}")
  set(_PHOTON_FETCHCONTENT_ARGS)
  if (OSSFS_DEPS_CACHE_DIR)
    foreach(_pdep rapidjson rapidxml rapidyaml)
      set(_pdep_dir "${OSSFS_DEPS_CACHE_DIR}/photon_deps/${_pdep}-src")
      if (EXISTS "${_pdep_dir}")
        ossfs_guard_cached_dir("photon_deps/${_pdep}-src" "${_pdep_dir}"
          "${OSSFS_DEPS_CACHE_DIR}" "${PHOTON_SRC_BUILD_DIR}")
        string(TOUPPER "${_pdep}" _PDEP_UPPER)
        list(APPEND _PHOTON_FETCHCONTENT_ARGS
          "-DFETCHCONTENT_SOURCE_DIR_${_PDEP_UPPER}=${_pdep_dir}")
      endif()
    endforeach()
  endif()
  ExternalProject_Add(PhotonLibOS
    PREFIX "${CMAKE_BINARY_DIR}/PhotonLibOS-prefix"
    URL "${PHOTON_SOURCE}"
    URL_HASH SHA256=7236024f866b782e60969504e142de32b349de87c2bde112e949be050747aa9b
    BINARY_DIR "${PHOTON_SRC_BUILD_DIR}"
    UPDATE_DISCONNECTED ON
    PATCH_COMMAND sh -c "patch --forward -p1 < '${PHOTON_HTTP_ALIGN_PATCH}' || true"
    DEPENDS ${_PHOTON_DEPS}
    CMAKE_ARGS
      ${_OSSFS_CCACHE_CMAKE_ARGS}
      ${_PHOTON_FETCHCONTENT_ARGS}
      -DCMAKE_BUILD_TYPE=${_PHOTON_BUILD_TYPE}
      -DCMAKE_CXX_FLAGS=${_PHOTON_EXTRA_CXX_FLAGS}
      -DPHOTON_CXX_STANDARD=17
      -DPHOTON_BUILD_TESTING=OFF
      -DPHOTON_BUILD_WITH_ASAN=${ENABLE_ASAN}
      -DPHOTON_ENABLE_ECOSYSTEM=ON
      -DPHOTON_ENABLE_LIBCURL=OFF
      -DPHOTON_ENABLE_BLK=OFF
      -DPHOTON_ENABLE_FUSE=OFF
      -DOPENSSL_INCLUDE_DIRS=${OPENSSL_INCLUDE_DIRS}
      -DOPENSSL_SSL_LIBRARIES=${_PHOTON_OPENSSL_SSL_LIB}
      -DOPENSSL_CRYPTO_LIBRARIES=${_PHOTON_OPENSSL_CRYPTO_LIB}
      -DAIO_INCLUDE_DIRS=${AIO_INCLUDE_DIRS}
      -DAIO_LIBRARIES=${AIO_LIBRARIES}
    BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR> --target _photon_static_archive copy_includes -- -j${_OSSFS_EXTPROJ_JOBS}
    INSTALL_COMMAND ""
    BUILD_BYPRODUCTS "${PHOTON_SRC_BUILD_DIR}/output/libphoton.a"
  )

  ExternalProject_Get_Property(PhotonLibOS SOURCE_DIR)
  message("patching PhotonLibOS with fault injections")
  add_custom_command(
    OUTPUT ${PHOTON_PATCHED_SRC_DIR}/ecosystem/oss_patched.cpp
           ${PHOTON_PATCHED_SRC_DIR}/net/security-context/tls-stream.cpp
           ${PHOTON_PATCHED_SRC_DIR}/.patched
    COMMAND ${CMAKE_COMMAND} -E remove_directory ${PHOTON_PATCHED_SRC_DIR}
    COMMAND cp -a ${SOURCE_DIR} ${PHOTON_PATCHED_SRC_DIR}
    COMMAND patch -p1 -d ${PHOTON_PATCHED_SRC_DIR} < ${PATCH_FILE}
    COMMAND ${CMAKE_COMMAND} -E touch ${PHOTON_PATCHED_SRC_DIR}/.patched
    DEPENDS PhotonLibOS ${PATCH_FILE}
    COMMENT "Copying PhotonLibOS source and applying photon_injections.patch..."
  )

  add_custom_target(photon_patched
    DEPENDS ${PHOTON_PATCHED_SRC_DIR}/.patched
  )

  set(PHOTONLIBOS_INCLUDE_DIRS "${PHOTON_SRC_BUILD_DIR}/include")
  set(PHOTONLIBOS_LIBRARIES "${PHOTON_SRC_BUILD_DIR}/output/libphoton.a")
endif()

set(OSSFS_CUSTOM_LIBFUSE FALSE)
if (OSSFS_LIBFUSE_PREFIX)
  ossfs_guard_cached_dir("OSSFS_LIBFUSE_PREFIX" "${OSSFS_LIBFUSE_PREFIX}" "" "${CMAKE_BINARY_DIR}")
  unset(OSSFS_CUSTOM_LIBFUSE_INCLUDE_DIR CACHE)
  unset(OSSFS_CUSTOM_LIBFUSE_LIBRARY CACHE)
  find_path(OSSFS_CUSTOM_LIBFUSE_INCLUDE_DIR fuse3/fuse_lowlevel.h
    PATHS "${OSSFS_LIBFUSE_PREFIX}/include" NO_DEFAULT_PATH)
  find_library(OSSFS_CUSTOM_LIBFUSE_LIBRARY NAMES fuse3
    PATHS "${OSSFS_LIBFUSE_PREFIX}/lib" "${OSSFS_LIBFUSE_PREFIX}/lib64" NO_DEFAULT_PATH)
  if (NOT OSSFS_CUSTOM_LIBFUSE_INCLUDE_DIR OR NOT OSSFS_CUSTOM_LIBFUSE_LIBRARY)
    message(FATAL_ERROR
      "OSSFS_LIBFUSE_PREFIX=${OSSFS_LIBFUSE_PREFIX} does not contain include/fuse3/fuse_lowlevel.h and lib/libfuse3")
  endif()
  set(LIBFUSE_INCLUDE_DIRS "${OSSFS_CUSTOM_LIBFUSE_INCLUDE_DIR}")
  set(LIBFUSE_LIBRARIES "${OSSFS_CUSTOM_LIBFUSE_LIBRARY}")
  set(OSSFS_CUSTOM_LIBFUSE TRUE)
  message(STATUS "Using custom libfuse3 from OSSFS_LIBFUSE_PREFIX=${OSSFS_LIBFUSE_PREFIX}: ${LIBFUSE_LIBRARIES}")
  if (OSSFS_LIBURING_PREFIX)
    ossfs_guard_cached_dir("OSSFS_LIBURING_PREFIX" "${OSSFS_LIBURING_PREFIX}" "" "${CMAKE_BINARY_DIR}")
    if (EXISTS "${OSSFS_LIBURING_PREFIX}/lib")
      set(LIBURING_LIB_DIR "${OSSFS_LIBURING_PREFIX}/lib")
    elseif (EXISTS "${OSSFS_LIBURING_PREFIX}/lib64")
      set(LIBURING_LIB_DIR "${OSSFS_LIBURING_PREFIX}/lib64")
    endif()
    if (LIBURING_LIB_DIR)
      message(STATUS "Using custom liburing from OSSFS_LIBURING_PREFIX=${OSSFS_LIBURING_PREFIX}: ${LIBURING_LIB_DIR}")
    endif()
  endif()
endif()

include_directories(src/)
include_directories(SYSTEM
  ${LIBFUSE_INCLUDE_DIRS}
  ${PHOTONLIBOS_INCLUDE_DIRS}
  ${OPENSSL_INCLUDE_DIRS}
  ${GFLAGS_INCLUDE_DIRS}
  ${CLI11_INCLUDE_DIRS}
  ${AIO_INCLUDE_DIRS}
  ${CITYHASH_INCLUDE_DIRS}
  ${JINDOSDK_INCLUDE_DIRS})

file(GLOB_RECURSE ossfs2_common_srcs RELATIVE "${PROJECT_SOURCE_DIR}"
  src/common/*.cpp
  src/fs/*.cpp
  src/oss/*.cpp
  src/metric/*.cpp
  src/credentials/*.cpp
  src/admin/*.cpp)

file(GLOB_RECURSE ossfs2_test_srcs RELATIVE "${PROJECT_SOURCE_DIR}"
  src/common/test/*.cpp
  src/fs/test/*.cpp
  src/fs/test/hdfs/*.cpp
  src/oss/clouddrive/test/*.cpp)

list(REMOVE_ITEM ossfs2_common_srcs ${ossfs2_test_srcs})

option(OSSFS_REQUIRE_CURL_CARES
  "Fail CMake configure if libcurl lacks genuine c-ares async DNS resolver (anti-curl#4852; rejects threaded libc resolver)" OFF)
include(cmake/cares.cmake)
include(cmake/coverage_crc64.cmake)

set(OSSFS_CURL_RPATH "")
if (TARGET ossfs_curl_static)
  # P41-9: Wire ENABLE_STATIC_CARES_CURL ExternalProject directly into CURL_*.
  set(CURL_FOUND TRUE)
  set(CURL_INCLUDE_DIRS "${OSSFS_STATIC_CURL_INCLUDE_DIR}")
  set(CURL_LIBRARIES "${OSSFS_STATIC_CURL_LIBRARY}")
  set(OSSFS_CURL_HAS_ASYNCH_DNS 1)
  set(OSSFS_CURL_HAS_CARES 1)
  message(STATUS "Using static c-ares libcurl ExternalProject: ${CURL_LIBRARIES}")
elseif (OSSFS_CURL_PREFIX)
  ossfs_guard_cached_dir("OSSFS_CURL_PREFIX" "${OSSFS_CURL_PREFIX}" "" "${CMAKE_BINARY_DIR}")
  find_path(OSSFS_CUSTOM_CURL_INCLUDE_DIR curl/curl.h
    PATHS "${OSSFS_CURL_PREFIX}/include" NO_DEFAULT_PATH)
  find_library(OSSFS_CUSTOM_CURL_LIBRARY NAMES curl
    PATHS "${OSSFS_CURL_PREFIX}/lib" "${OSSFS_CURL_PREFIX}/lib64" NO_DEFAULT_PATH)
  if (NOT OSSFS_CUSTOM_CURL_INCLUDE_DIR OR NOT OSSFS_CUSTOM_CURL_LIBRARY)
    message(FATAL_ERROR
      "OSSFS_CURL_PREFIX=${OSSFS_CURL_PREFIX} does not contain include/curl/curl.h and lib/libcurl")
  endif()
  set(CURL_FOUND TRUE)
  set(CURL_INCLUDE_DIRS "${OSSFS_CUSTOM_CURL_INCLUDE_DIR}")
  set(CURL_LIBRARIES "${OSSFS_CUSTOM_CURL_LIBRARY}")
  get_filename_component(OSSFS_CURL_RPATH "${OSSFS_CUSTOM_CURL_LIBRARY}" DIRECTORY)
  message(STATUS "Using custom libcurl from OSSFS_CURL_PREFIX=${OSSFS_CURL_PREFIX}: ${CURL_LIBRARIES}")
else()
  find_package(CURL QUIET)
  if (NOT CURL_FOUND)
    set(CURL_LIBRARIES "")
  endif()
endif()

# P48-1: Keep ${OPENSSL_LIBRARIES} AFTER ${CURL_LIBRARIES} ${OSSFS_CARES_LINK_LIBS}
# on all executable link lines so GNU ld resolves static libcurl.a + libphoton.a
# OpenSSL symbols strictly left-to-right when ENABLE_STATIC_CARES_CURL=ON.
set(static_deps
  ${PHOTONLIBOS_LIBRARIES}
  ${GFLAGS_LIBRARIES}
  ${AIO_LIBRARIES}
  ${CITYHASH_LIBRARIES})

if (NOT TARGET ossfs_curl_static)
  set(OSSFS_CURL_HAS_ASYNCH_DNS 0)
  set(OSSFS_CURL_HAS_CARES 0)
endif()
if (CURL_FOUND AND NOT TARGET ossfs_curl_static)
  set(_CURL_CONFIG_BIN "")
  if (OSSFS_CURL_PREFIX AND EXISTS "${OSSFS_CURL_PREFIX}/bin/curl-config")
    set(_CURL_CONFIG_BIN "${OSSFS_CURL_PREFIX}/bin/curl-config")
  else()
    find_program(_CURL_CONFIG_BIN NAMES curl-config)
  endif()
  if (_CURL_CONFIG_BIN)
    execute_process(
      COMMAND "${_CURL_CONFIG_BIN}" --features
      OUTPUT_VARIABLE _CURL_FEATURES
      OUTPUT_STRIP_TRAILING_WHITESPACE
      ERROR_QUIET)
    if (_CURL_FEATURES MATCHES "AsynchDNS")
      set(OSSFS_CURL_HAS_ASYNCH_DNS 1)
    endif()
    # P21 (P1-5): Debian/Ubuntu libcurl prints `AsynchDNS` even when built with
    # the threaded libc resolver (vulnerable to curl#4852). Inspect --libs /
    # --static-libs AND ldd/readelf linkage for genuine c-ares (`libcares`).
    execute_process(
      COMMAND "${_CURL_CONFIG_BIN}" --static-libs
      OUTPUT_VARIABLE _CURL_STATIC_LIBS
      OUTPUT_STRIP_TRAILING_WHITESPACE
      ERROR_QUIET)
    execute_process(
      COMMAND "${_CURL_CONFIG_BIN}" --libs
      OUTPUT_VARIABLE _CURL_LIBS
      OUTPUT_STRIP_TRAILING_WHITESPACE
      ERROR_QUIET)
    if ("${_CURL_STATIC_LIBS} ${_CURL_LIBS}" MATCHES "(^|[ \t/-])(lcares|libcares)")
      set(OSSFS_CURL_HAS_CARES 1)
    elseif (OSSFS_CUSTOM_CURL_LIBRARY AND EXISTS "${OSSFS_CUSTOM_CURL_LIBRARY}")
      execute_process(
        COMMAND ldd "${OSSFS_CUSTOM_CURL_LIBRARY}"
        OUTPUT_VARIABLE _CURL_LDD_OUT
        ERROR_QUIET)
      if (_CURL_LDD_OUT MATCHES "libcares")
        set(OSSFS_CURL_HAS_CARES 1)
      endif()
    endif()
    if (OSSFS_CURL_HAS_CARES)
      message(STATUS "libcurl genuine c-ares async DNS verified via ${_CURL_CONFIG_BIN}")
    elseif (OSSFS_CURL_HAS_ASYNCH_DNS)
      if (OSSFS_REQUIRE_CURL_CARES)
        message(FATAL_ERROR
          "libcurl reports AsynchDNS but lacks c-ares linkage (threaded libc resolver is vulnerable to curl#4852); required by OSSFS_REQUIRE_CURL_CARES=ON")
      else()
        message(STATUS
          "libcurl has AsynchDNS without c-ares (threaded libc resolver); pass -DOSSFS_REQUIRE_CURL_CARES=ON with a c-ares libcurl to enforce c-ares")
      endif()
    else()
      if (OSSFS_REQUIRE_CURL_CARES)
        message(FATAL_ERROR
          "libcurl lacks AsynchDNS/c-ares (features='${_CURL_FEATURES}'); required by OSSFS_REQUIRE_CURL_CARES=ON")
      else()
        message(WARNING
          "libcurl lacks AsynchDNS/c-ares (features='${_CURL_FEATURES}'); synchronous DNS may stall on curl#4852")
      endif()
    endif()
  endif()
endif()

# Place the heaviest multi-GiB C++ translation units in a dedicated OBJECT
# library bound to Ninja's `heavy_compile` job pool so low-RAM hosts never
# compile multiple multi-GiB TUs simultaneously and thrash swap, while letting
# medium/light TUs utilize remaining CPU cores concurrently.
set(_OSSFS_HEAVY_COMMON_CANDIDATES
  src/fs/fs.cpp
  src/fs/file_writer.cpp
  src/oss/clouddrive/cd_onedrive.cpp
  src/oss/clouddrive/cd_s3.cpp)
set(_OSSFS_HEAVY_COMMON_SRCS)
foreach(_hsrc IN LISTS _OSSFS_HEAVY_COMMON_CANDIDATES)
  list(FIND ossfs2_common_srcs "${_hsrc}" _hidx)
  if (NOT _hidx EQUAL -1)
    list(APPEND _OSSFS_HEAVY_COMMON_SRCS "${_hsrc}")
    list(REMOVE_ITEM ossfs2_common_srcs "${_hsrc}")
  endif()
endforeach()

set(_OSSFS_COMMON_TARGETS ossfs2_common)
set(_OSSFS_COMMON_EXTRA_OBJS)
if (_OSSFS_HEAVY_COMMON_SRCS)
  add_library(ossfs2_common_heavy OBJECT ${_OSSFS_HEAVY_COMMON_SRCS})
  if (_OSSFS_USE_HEAVY_POOL)
    set_target_properties(ossfs2_common_heavy PROPERTIES JOB_POOL_COMPILE heavy_compile)
  endif()
  list(APPEND _OSSFS_COMMON_TARGETS ossfs2_common_heavy)
  list(APPEND _OSSFS_COMMON_EXTRA_OBJS $<TARGET_OBJECTS:ossfs2_common_heavy>)
endif()

# List $<TARGET_OBJECTS:ossfs2_common_heavy> first so Ninja starts the
# heavy_compile pool immediately at t=0 in parallel with light TUs rather than
# leaving a serial heavy-TU tail after light TUs complete.
add_library(ossfs2_common STATIC ${_OSSFS_COMMON_EXTRA_OBJS} ${ossfs2_common_srcs} ${_OSSFS_BUILD_VERSION_CPP})
foreach(_ctgt IN LISTS _OSSFS_COMMON_TARGETS)
  target_compile_options(${_ctgt} PRIVATE -Wnon-virtual-dtor -Wno-error=non-virtual-dtor)
  add_dependencies(${_ctgt} ossfs_build_version_gen)
  if (TARGET ossfs_cares_static)
    add_dependencies(${_ctgt} ossfs_cares_static)
  endif()
  if (TARGET ossfs_curl_static)
    add_dependencies(${_ctgt} ossfs_curl_static)
  endif()
  if (OSSFS_CARES_LINK_LIBS AND CARES_INCLUDE_DIR)
    target_include_directories(${_ctgt} PRIVATE ${CARES_INCLUDE_DIR})
  endif()
endforeach()
if (ENABLE_TESTING AND ENABLE_COVERAGE)
  # P31 + P34-9 + P55 (P3-15): Keep CRC/checksum/crypto-heavy TUs at -O2 in coverage builds.
  ossfs_apply_coverage_crc64_opt(
    src/fs/disk_cache.cpp
    src/oss/oss_store.cpp
    src/oss/clouddrive/cd_s3.cpp)
endif()
if (CURL_FOUND)
  target_include_directories(ossfs2_common PRIVATE ${CURL_INCLUDE_DIRS})
  target_compile_definitions(ossfs2_common PUBLIC
    OSSFS_HAVE_LIBCURL=1
    OSSFS_CURL_HAS_ASYNCH_DNS=${OSSFS_CURL_HAS_ASYNCH_DNS}
    OSSFS_CURL_HAS_CARES=${OSSFS_CURL_HAS_CARES})
  if (TARGET ossfs2_common_heavy)
    target_include_directories(ossfs2_common_heavy PRIVATE ${CURL_INCLUDE_DIRS})
    target_compile_definitions(ossfs2_common_heavy PRIVATE
      OSSFS_HAVE_LIBCURL=1
      OSSFS_CURL_HAS_ASYNCH_DNS=${OSSFS_CURL_HAS_ASYNCH_DNS}
      OSSFS_CURL_HAS_CARES=${OSSFS_CURL_HAS_CARES})
  endif()
endif()

target_sources(ossfs2_common PRIVATE
  ${PHOTON_PATCHED_SRC_DIR}/ecosystem/oss_patched.cpp
  ${PHOTON_PATCHED_SRC_DIR}/net/security-context/tls-stream.cpp
)
set_source_files_properties(
  ${PHOTON_PATCHED_SRC_DIR}/ecosystem/oss_patched.cpp
  ${PHOTON_PATCHED_SRC_DIR}/net/security-context/tls-stream.cpp
  PROPERTIES SKIP_PRECOMPILE_HEADERS ON
)
set_source_files_properties(
  ${PHOTON_PATCHED_SRC_DIR}/ecosystem/oss_patched.cpp
  PROPERTIES COMPILE_OPTIONS "-Wno-non-virtual-dtor"
)
set_source_files_properties(
  ${PHOTON_PATCHED_SRC_DIR}/net/security-context/tls-stream.cpp
  PROPERTIES COMPILE_OPTIONS "-Wno-unused-value;-Wno-non-virtual-dtor"
)
include_directories(SYSTEM ${PHOTON_PATCHED_SRC_DIR}/ecosystem)

# P0-4 + P2-4: Fast local dev build profile (-O1 -g1, or -O0 -g0 when
# OSSFS_ULTRA_FAST_BUILD=ON without sanitizers); automatically disabled for
# packaging or SEPARATE_DEBUG_SYMBOLS=ON.
set(_OSSFS_FAST_DEV_ACTIVE FALSE)
set(_OSSFS_FAST_DEV_FLAGS "")
if ((OSSFS_FAST_DEV_BUILD OR OSSFS_ULTRA_FAST_BUILD) AND NOT SEPARATE_DEBUG_SYMBOLS AND NOT CPACK_GENERATOR)
  set(_OSSFS_FAST_DEV_ACTIVE TRUE)
  if (OSSFS_ULTRA_FAST_BUILD AND NOT ENABLE_ASAN AND NOT ENABLE_UBSAN AND NOT ENABLE_TSAN)
    set(_OSSFS_FAST_DEV_FLAGS -O0 -g0)
    message(STATUS "OSSFS_ULTRA_FAST_BUILD=ON: using -O0 -g0 for ossfs2_common and ossfs2")
  else()
    set(_OSSFS_FAST_DEV_FLAGS -O1 -g1)
    message(STATUS "OSSFS_FAST_DEV_BUILD=ON: using -O1 -g1 for ossfs2_common and ossfs2")
  endif()
  foreach(_ctgt IN LISTS _OSSFS_COMMON_TARGETS)
    target_compile_options(${_ctgt} PRIVATE ${_OSSFS_FAST_DEV_FLAGS})
  endforeach()
endif()

# Compact debug info (-g1) for release RelWithDebInfo builds: preserves full
# -O2 optimization and file:line backtraces while cutting DWARF compile RAM
# (~40%) and unstripped binary size (~3x). Disabled for packaging/debuginfo.
set(_OSSFS_COMPACT_DEBUG_ACTIVE FALSE)
if (OSSFS_COMPACT_DEBUG AND NOT _OSSFS_FAST_DEV_ACTIVE AND NOT SEPARATE_DEBUG_SYMBOLS AND NOT CPACK_GENERATOR
    AND CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
  set(_OSSFS_COMPACT_DEBUG_ACTIVE TRUE)
  message(STATUS "OSSFS_COMPACT_DEBUG=ON: using -g1 line-table debug info on RelWithDebInfo targets")
  foreach(_ctgt IN LISTS _OSSFS_COMMON_TARGETS)
    target_compile_options(${_ctgt} PRIVATE -g1)
  endforeach()
endif()

# P1-3 + P2-4: Optional Precompiled Headers (PCH) covering stable STL + heavy
# conflict-free PhotonLibOS headers across ossfs2_common, ossfs2, and ossfs2-test.
set(_OSSFS_PCH_HEADERS
  <algorithm> <atomic> <chrono> <condition_variable> <cstdint> <cstring>
  <deque> <functional> <list> <map> <memory> <mutex> <optional> <set>
  <shared_mutex> <sstream> <string> <string_view> <thread>
  <unordered_map> <unordered_set> <utility> <vector>
  <photon/common/alog.h> <photon/thread/thread.h> <photon/thread/timer.h>)
if (ENABLE_PCH AND NOT (CMAKE_VERSION VERSION_LESS 3.16))
  target_precompile_headers(ossfs2_common PRIVATE ${_OSSFS_PCH_HEADERS})
  if (TARGET ossfs2_common_heavy)
    target_precompile_headers(ossfs2_common_heavy PRIVATE ${_OSSFS_PCH_HEADERS})
  endif()
  message(STATUS "ENABLE_PCH=ON: enabled STL+PhotonLibOS precompiled headers on ossfs2_common")
endif()

foreach(_ctgt IN LISTS _OSSFS_COMMON_TARGETS)
  if (OSSFS_CUSTOM_LIBFUSE)
    add_dependencies(${_ctgt} PhotonLibOS photon_patched JindoSDK)
  else()
    add_dependencies(${_ctgt} libfuse PhotonLibOS photon_patched JindoSDK)
  endif()
  if (actually_built)
    add_dependencies(${_ctgt} ${actually_built})
  endif ()
endforeach()

# Optional glibc 2.36 compatibility shim (wraps glibc 2.38+ __isoc23_* symbols).
set(_OSSFS_GLIBC236_LINK_LIBS)
set(_OSSFS_GLIBC236_LINK_OPTS)
if (OSSFS_GLIBC_COMPAT_236)
  add_library(ossfs2_glibc236_compat STATIC cmake/glibc236_compat.c)
  target_compile_options(ossfs2_glibc236_compat PRIVATE -O2 -Wall -Wextra -Werror)
  set(_OSSFS_GLIBC236_LINK_LIBS ossfs2_glibc236_compat)
  set(_OSSFS_GLIBC236_LINK_OPTS
    -Wl,--wrap=__isoc23_sscanf
    -Wl,--wrap=__isoc23_vsscanf
    -Wl,--wrap=__isoc23_fscanf
    -Wl,--wrap=__isoc23_strtol
    -Wl,--wrap=__isoc23_strtoul
    -Wl,--wrap=__isoc23_strtoll
    -Wl,--wrap=__isoc23_strtoull
    -Wl,--wrap=__isoc23_strtoimax
    -Wl,--wrap=__isoc23_strtoumax)
  message(STATUS "OSSFS_GLIBC_COMPAT_236=ON: wrapping glibc 2.38+ __isoc23_* symbols for glibc 2.36 hosts")
endif()

file(GLOB ossfs2_srcs RELATIVE "${PROJECT_SOURCE_DIR}" 
  src/*.cpp)

add_executable(ossfs2 ${ossfs2_srcs})
target_compile_options(ossfs2 PRIVATE -Wnon-virtual-dtor -Wno-error=non-virtual-dtor)
add_dependencies(ossfs2 CLI11 PhotonLibOS)
if (_OSSFS_USE_HEAVY_POOL)
  set_target_properties(ossfs2 PROPERTIES JOB_POOL_COMPILE heavy_compile)
endif()
if (_OSSFS_USE_LINK_POOL)
  set_target_properties(ossfs2 PROPERTIES JOB_POOL_LINK link_pool)
endif()
if (_OSSFS_FAST_DEV_ACTIVE)
  target_compile_options(ossfs2 PRIVATE ${_OSSFS_FAST_DEV_FLAGS})
elseif (_OSSFS_COMPACT_DEBUG_ACTIVE)
  target_compile_options(ossfs2 PRIVATE -g1)
endif()
if (ENABLE_PCH AND NOT (CMAKE_VERSION VERSION_LESS 3.16))
  target_precompile_headers(ossfs2 PRIVATE ${_OSSFS_PCH_HEADERS})
  message(STATUS "ENABLE_PCH=ON: enabled STL+PhotonLibOS precompiled headers on ossfs2")
endif()

# we will install libfuse to /usr/local/lib64/ossfs2, make sure ossfs2 
# can find it instead of using the system one
set(OSSFS2_RPATH "/usr/local/lib64/ossfs2")
set(COMMON_RPATH "/usr/lib:/usr/lib64:/usr/local/lib:/usr/local/lib64")
get_filename_component(LIBFUSE_LIB_DIR ${LIBFUSE_LIBRARIES} DIRECTORY)
get_filename_component(JINDOSDK_LIB_DIR ${JINDOSDK_LIBRARIES} DIRECTORY)
get_filename_component(JINDOSDK_PARENT_DIR ${JINDOSDK_LIB_DIR} DIRECTORY)
get_filename_component(JINDOSDK_DIR_NAME ${JINDOSDK_PARENT_DIR} NAME)
set(OSSFS_CURL_RPATH_PREFIX "")
if (OSSFS_CURL_RPATH)
  set(OSSFS_CURL_RPATH_PREFIX "${OSSFS_CURL_RPATH}:")
endif()
set(OSSFS_LIBFUSE_RPATH_PREFIX "")
if (OSSFS_CUSTOM_LIBFUSE)
  set(OSSFS_LIBFUSE_RPATH_PREFIX "${LIBFUSE_LIB_DIR}:")
endif()
set(OSSFS_LIBURING_RPATH_PREFIX "")
if (LIBURING_LIB_DIR)
  set(OSSFS_LIBURING_RPATH_PREFIX "${LIBURING_LIB_DIR}:")
endif()
set_target_properties(ossfs2 PROPERTIES
  BUILD_RPATH "${OSSFS_CURL_RPATH_PREFIX}${OSSFS_LIBFUSE_RPATH_PREFIX}${OSSFS_LIBURING_RPATH_PREFIX}$ORIGIN:${LIBFUSE_LIB_DIR}:${JINDOSDK_LIB_DIR}:$ORIGIN/${JINDOSDK_DIR_NAME}/lib:${OSSFS2_RPATH}:${COMMON_RPATH}"
  INSTALL_RPATH "$ORIGIN/../lib64/ossfs2:${OSSFS2_RPATH}:${OSSFS_CURL_RPATH_PREFIX}${OSSFS_LIBFUSE_RPATH_PREFIX}$ORIGIN:${COMMON_RPATH}")

target_compile_definitions(ossfs2 PRIVATE
  OSSFS_VERSION_ID=${OSSFS_VERSION_ID})
target_link_options(ossfs2 PRIVATE
  -Wl,--gc-sections -Wl,--as-needed ${_OSSFS_GLIBC236_LINK_OPTS})

# P40-2: Security hardening flags (`ENABLE_HARDENING=ON`) and optional LTO
# (`ENABLE_LTO=ON`). `_FORTIFY_SOURCE=2` is applied strictly to optimized
# non-sanitizer production targets (and explicitly excluded from `ossfs2_bypass`).
if (ENABLE_HARDENING)
  set(_OSSFS_HARDEN_COMPILE -fstack-protector-strong)
  if (NOT (CMAKE_BUILD_TYPE STREQUAL "Debug") AND NOT ENABLE_ASAN AND NOT ENABLE_UBSAN AND NOT ENABLE_TSAN)
    list(APPEND _OSSFS_HARDEN_COMPILE -D_FORTIFY_SOURCE=2)
  endif()
  foreach(_ctgt IN LISTS _OSSFS_COMMON_TARGETS)
    target_compile_options(${_ctgt} PRIVATE ${_OSSFS_HARDEN_COMPILE})
  endforeach()
  target_compile_options(ossfs2 PRIVATE ${_OSSFS_HARDEN_COMPILE} -fPIE)
  target_link_options(ossfs2 PRIVATE
    -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
endif()
if (ENABLE_LTO)
  foreach(_ctgt IN LISTS _OSSFS_COMMON_TARGETS)
    target_compile_options(${_ctgt} PRIVATE -flto)
  endforeach()
  target_compile_options(ossfs2 PRIVATE -flto)
  target_link_options(ossfs2 PRIVATE -flto)
endif()

# P39-5: Pre-exec THP-disable launcher (`ossfs2-prctl-exec`)
add_executable(ossfs2-prctl-exec tools/ossfs2_prctl_exec.c)
target_compile_options(ossfs2-prctl-exec PRIVATE -Wall -Wextra -Werror)
if (ENABLE_HARDENING)
  target_compile_options(ossfs2-prctl-exec PRIVATE -fstack-protector-strong -fPIE)
  target_link_options(ossfs2-prctl-exec PRIVATE
    -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
endif()
if (OSSFS_GLIBC_COMPAT_236)
  target_link_options(ossfs2-prctl-exec PRIVATE ${_OSSFS_GLIBC236_LINK_OPTS})
  target_link_libraries(ossfs2-prctl-exec PRIVATE ${_OSSFS_GLIBC236_LINK_LIBS})
endif()
install(TARGETS ossfs2-prctl-exec RUNTIME DESTINATION /usr/local/bin COMPONENT main)

# P77 (G71-P1-39): Standalone FSX_IOC_GET_DIR_STATE diagnostic CLI (`ossfs2-get-dir-state`)
add_executable(ossfs2-get-dir-state tools/fsx_get_dir_state.c)
target_compile_options(ossfs2-get-dir-state PRIVATE -Wall -Wextra -Werror)
if (ENABLE_HARDENING)
  target_compile_options(ossfs2-get-dir-state PRIVATE -fstack-protector-strong -fPIE)
  target_link_options(ossfs2-get-dir-state PRIVATE
    -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
endif()
if (OSSFS_GLIBC_COMPAT_236)
  target_link_options(ossfs2-get-dir-state PRIVATE ${_OSSFS_GLIBC236_LINK_OPTS})
  target_link_libraries(ossfs2-get-dir-state PRIVATE ${_OSSFS_GLIBC236_LINK_LIBS})
endif()
install(TARGETS ossfs2-get-dir-state RUNTIME DESTINATION /usr/local/bin COMPONENT main)

# P55 (P2-33) + P74 (G71-P0-37): Standalone offline C++ cache/WAL/staging parser (`ossfs2-cache-parser`)
add_executable(ossfs2-cache-parser tools/ossfs2_cache_parser.cpp)
target_compile_options(ossfs2-cache-parser PRIVATE -Wnon-virtual-dtor -Wno-error=non-virtual-dtor)
if (_OSSFS_COMPACT_DEBUG_ACTIVE)
  target_compile_options(ossfs2-cache-parser PRIVATE -g1)
endif()
if (_OSSFS_USE_LINK_POOL)
  set_target_properties(ossfs2-cache-parser PROPERTIES JOB_POOL_LINK link_pool)
endif()
if (CURL_FOUND)
  target_include_directories(ossfs2-cache-parser PRIVATE ${CURL_INCLUDE_DIRS})
endif()
if (ENABLE_HARDENING)
  target_compile_options(ossfs2-cache-parser PRIVATE ${_OSSFS_HARDEN_COMPILE} -fPIE)
  target_link_options(ossfs2-cache-parser PRIVATE
    -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
endif()
target_link_options(ossfs2-cache-parser PRIVATE -Wl,--gc-sections -Wl,--as-needed ${_OSSFS_GLIBC236_LINK_OPTS})
target_link_libraries(ossfs2-cache-parser PRIVATE ossfs2_common ${static_deps}
  ${LIBFUSE_LIBRARIES} ${CURL_LIBRARIES} ${OSSFS_CARES_LINK_LIBS}
  ${OPENSSL_LIBRARIES} ${_OSSFS_GLIBC236_LINK_LIBS} z rt dl pthread ${_OSSFS_STDLIB_LINK_FLAGS}
  -Wl,--exclude-libs,libssl.a:libcrypto.a)
set_target_properties(ossfs2-cache-parser PROPERTIES
  BUILD_RPATH "${OSSFS_CURL_RPATH_PREFIX}${OSSFS_LIBFUSE_RPATH_PREFIX}${OSSFS_LIBURING_RPATH_PREFIX}$ORIGIN:${LIBFUSE_LIB_DIR}:${JINDOSDK_LIB_DIR}:$ORIGIN/${JINDOSDK_DIR_NAME}/lib:${OSSFS2_RPATH}:${COMMON_RPATH}"
  INSTALL_RPATH "$ORIGIN/../lib64/ossfs2:${OSSFS2_RPATH}:${OSSFS_CURL_RPATH_PREFIX}${OSSFS_LIBFUSE_RPATH_PREFIX}$ORIGIN:${COMMON_RPATH}")
install(TARGETS ossfs2-cache-parser RUNTIME DESTINATION /usr/local/bin COMPONENT main)

# P56 (P0-B04) + P78 (G71-P2-16): Build-time schema capability stamp extracted from src/fuse_upgrade.h
add_custom_command(TARGET ossfs2 POST_BUILD
  COMMAND bash "${CMAKE_SOURCE_DIR}/cmake/stamp_capability.sh"
    "${CMAKE_BINARY_DIR}/ossfs2.capability" "${OSSFS_VERSION_ID}" "auto" "${CMAKE_SOURCE_DIR}/src/fuse_upgrade.h"
  COMMENT "Stamping ossfs2 schema capability manifest"
  VERBATIM)

# P40-3 + P44-4: Optional libFuzzer targets (`-DENABLE_FUZZERS=ON`, Clang)
if (ENABLE_FUZZERS)
  foreach(_fuzzer
          fuzz_s3_xml fuzz_cred_json fuzz_uds_frame fuzz_http_date
          fuzz_vhost_device_state fuzz_virtiofs_frame fuzz_vduse_reconnect_log)
    add_executable(${_fuzzer} test/fuzz/${_fuzzer}.cpp)
    target_compile_options(${_fuzzer} PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer)
    target_link_options(${_fuzzer} PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_libraries(${_fuzzer} PRIVATE ossfs2_common ${static_deps}
      ${LIBFUSE_LIBRARIES} ${CURL_LIBRARIES} ${OSSFS_CARES_LINK_LIBS}
      ${OPENSSL_LIBRARIES} z rt dl pthread)
  endforeach()
endif()

target_link_libraries(ossfs2 ossfs2_common ${static_deps} ${LIBFUSE_LIBRARIES}
  ${CURL_LIBRARIES} ${OSSFS_CARES_LINK_LIBS} ${OPENSSL_LIBRARIES}
  ${_OSSFS_GLIBC236_LINK_LIBS} z rt dl pthread ${_OSSFS_STDLIB_LINK_FLAGS}
  -Wl,--exclude-libs,libssl.a:libcrypto.a)

# DAOS libioil-style LD_PRELOAD transparent read-bypass library for older Linux
# kernels (3.10 / 4.19 / 5.4 / 5.15) lacking FUSE_PASSTHROUGH / FUSE_IO_URING.
add_library(ossfs2_bypass SHARED src/bypass/ossfs2_bypass.c)
set(_OSSFS2_EXPMAP "${CMAKE_CURRENT_SOURCE_DIR}/src/ossfs2.expmap")
set_target_properties(ossfs2_bypass PROPERTIES
  C_STANDARD 11
  C_STANDARD_REQUIRED ON
  C_EXTENSIONS ON
  INCLUDE_DIRECTORIES "${PROJECT_SOURCE_DIR}/src"
  INSTALL_RPATH ""
  LINK_DEPENDS "${_OSSFS2_EXPMAP}")
target_compile_options(ossfs2_bypass PRIVATE
  -Wall -Wextra -Werror -U_FORTIFY_SOURCE -U_FILE_OFFSET_BITS)
target_link_options(ossfs2_bypass PRIVATE
  "-Wl,--version-script=${_OSSFS2_EXPMAP}"
  "-Wl,-Bsymbolic")
target_link_libraries(ossfs2_bypass PRIVATE ${CMAKE_DL_LIBS} pthread)

if (SEPARATE_DEBUG_SYMBOLS OR CPACK_GENERATOR)
  add_custom_command(TARGET ossfs2 POST_BUILD
    COMMAND ${CMAKE_OBJCOPY} --only-keep-debug $<TARGET_FILE:ossfs2> $<TARGET_FILE:ossfs2>.debug
    COMMAND ${CMAKE_STRIP} --strip-debug $<TARGET_FILE:ossfs2>
    COMMAND ${CMAKE_OBJCOPY} --add-gnu-debuglink=$<TARGET_FILE:ossfs2>.debug $<TARGET_FILE:ossfs2>
    COMMENT "Stripping debug symbols from ossfs2 and creating separate debug file"
    VERBATIM)
endif()

install(TARGETS ossfs2 RUNTIME DESTINATION /usr/local/bin COMPONENT main)
install(TARGETS ossfs2_bypass LIBRARY DESTINATION /usr/local/lib64/ossfs2 COMPONENT main)
set(_OSSFS_PATCH_RPATH_SCRIPT "${CMAKE_BINARY_DIR}/ossfs2_patch_rpath.cmake")
file(WRITE "${_OSSFS_PATCH_RPATH_SCRIPT}"
  "file(RPATH_CHANGE FILE \"\${FILE}\" OLD_RPATH \"\${OLD_RPATH}\" NEW_RPATH \"\$ORIGIN\")\n")

# Preserve SONAME symlinks (e.g. libfuse3.so.4 -> libfuse3.so.3.19.0) for both
# libfuse master source builds and custom OSSFS_LIBFUSE_PREFIX installations.
install(CODE "
  execute_process(COMMAND \${CMAKE_COMMAND} -E make_directory
    \"\$ENV{DESTDIR}/usr/local/lib64/ossfs2\")
  file(GLOB _ossfs_fuse_libs \"${LIBFUSE_LIB_DIR}/libfuse3.so*\")
  foreach(_lib IN LISTS _ossfs_fuse_libs)
    execute_process(COMMAND cp -a \"\${_lib}\"
      \"\$ENV{DESTDIR}/usr/local/lib64/ossfs2/\")
  endforeach()
" COMPONENT main)

if (LIBURING_LIB_DIR)
  # Bundle shared liburing.so alongside libfuse3.so in /usr/local/lib64/ossfs2
  # and normalize libfuse3's RUNPATH to $ORIGIN so it never falls back to an
  # older system liburing.so.2.
  install(CODE "
    execute_process(COMMAND \${CMAKE_COMMAND} -E make_directory
      \"\$ENV{DESTDIR}/usr/local/lib64/ossfs2\")
    file(GLOB _ossfs_uring_libs \"${LIBURING_LIB_DIR}/liburing.so*\")
    foreach(_lib IN LISTS _ossfs_uring_libs)
      execute_process(COMMAND cp -a \"\${_lib}\"
        \"\$ENV{DESTDIR}/usr/local/lib64/ossfs2/\")
    endforeach()
    find_program(_patchelf patchelf)
    file(GLOB _installed_fuse_so \"\$ENV{DESTDIR}/usr/local/lib64/ossfs2/libfuse3.so*\")
    foreach(_so IN LISTS _installed_fuse_so)
      if (NOT IS_SYMLINK \"\${_so}\")
        if (_patchelf)
          execute_process(COMMAND \"\${_patchelf}\" --set-rpath \"\\\$ORIGIN\" \"\${_so}\"
            ERROR_QUIET)
        else()
          execute_process(
            COMMAND \"\${CMAKE_COMMAND}\"
              \"-DFILE=\${_so}\"
              \"-DOLD_RPATH=\$ORIGIN:${LIBURING_LIB_DIR}\"
              -P \"${_OSSFS_PATCH_RPATH_SCRIPT}\"
            OUTPUT_QUIET ERROR_QUIET)
        endif()
      endif()
    endforeach()
  " COMPONENT main)
endif()

# Install JindoSDK shared library.
# Use execute_process with cp to follow symlinks and install the real file,
# avoiding a self-referencing symlink when install(FILES RENAME) target
# matches an intermediate symlink name (libjindosdk_c.so -> .so.6 -> .so.6.10.4).
install(CODE "
  execute_process(COMMAND \${CMAKE_COMMAND} -E make_directory
    \"\$ENV{DESTDIR}/usr/local/lib64/ossfs2\")
  execute_process(COMMAND cp
    \"${JINDOSDK_LIBRARIES}\"
    \"\$ENV{DESTDIR}/usr/local/lib64/ossfs2/libjindosdk_c.so.6\")
" COMPONENT main)

if (OSSFS_CURL_RPATH)
  # Bundle custom HTTP/3 libcurl and its co-located ngtcp2/nghttp3 shared libs
  # alongside libfuse3/libjindosdk so packaged installs are self-contained.
  install(CODE "
    execute_process(COMMAND \${CMAKE_COMMAND} -E make_directory
      \"\$ENV{DESTDIR}/usr/local/lib64/ossfs2\")
    file(GLOB _ossfs_curl_libs
      \"${OSSFS_CURL_RPATH}/libcurl.so*\"
      \"${OSSFS_CURL_RPATH}/libngtcp2*.so*\"
      \"${OSSFS_CURL_RPATH}/libnghttp3*.so*\")
    foreach(_lib IN LISTS _ossfs_curl_libs)
      execute_process(COMMAND cp -a \"\${_lib}\"
        \"\$ENV{DESTDIR}/usr/local/lib64/ossfs2/\")
    endforeach()
    find_program(_patchelf patchelf)
    file(GLOB _installed_curl_so
      \"\$ENV{DESTDIR}/usr/local/lib64/ossfs2/libcurl.so*\"
      \"\$ENV{DESTDIR}/usr/local/lib64/ossfs2/libngtcp2*.so*\"
      \"\$ENV{DESTDIR}/usr/local/lib64/ossfs2/libnghttp3*.so*\")
    foreach(_so IN LISTS _installed_curl_so)
      if (NOT IS_SYMLINK \"\${_so}\")
        if (_patchelf)
          execute_process(COMMAND \"\${_patchelf}\" --set-rpath \"\\\$ORIGIN\" \"\${_so}\"
            ERROR_QUIET)
        else()
          execute_process(
            COMMAND \"\${CMAKE_COMMAND}\"
              \"-DFILE=\${_so}\"
              \"-DOLD_RPATH=${OSSFS_CURL_RPATH}\"
              -P \"${_OSSFS_PATCH_RPATH_SCRIPT}\"
            OUTPUT_QUIET ERROR_QUIET)
        endif()
      endif()
    endforeach()
  " COMPONENT main)
endif()

# P59 (N-P0-25) + P66 (G63-P0-31): Install mount/umount helpers, runtime scripts,
# schema capability manifest, systemd units, and upgrade hooks cleanly.
install(PROGRAMS
        ${CMAKE_SOURCE_DIR}/tools/mount.ossfs2
        ${CMAKE_SOURCE_DIR}/tools/umount.ossfs2
        DESTINATION /usr/sbin
        COMPONENT main)
install(PROGRAMS
        ${CMAKE_SOURCE_DIR}/tools/ossfs2_prepare.sh
        ${CMAKE_SOURCE_DIR}/tools/check_uds_ready.sh
        ${CMAKE_SOURCE_DIR}/tools/umount.ossfs2
        ${CMAKE_SOURCE_DIR}/tools/ossfs2_rollback.sh
        ${CMAKE_SOURCE_DIR}/tools/start_ossfs2_daemon.sh
        ${CMAKE_SOURCE_DIR}/tools/reload_ossfs2_daemon.sh
        DESTINATION /usr/local/bin
        COMPONENT main)
install(PROGRAMS
        ${CMAKE_SOURCE_DIR}/deploy/bin/fusedaemon_run
        ${CMAKE_SOURCE_DIR}/deploy/bin/fusemonitor_run
        DESTINATION /usr/local/lib/ossfs2
        COMPONENT main)
install(FILES ${CMAKE_BINARY_DIR}/ossfs2.capability
        DESTINATION /usr/local/share/ossfs2
        COMPONENT main
        OPTIONAL)
install(DIRECTORY ${CMAKE_SOURCE_DIR}/tools/
        DESTINATION /usr/local/share/ossfs2/tools
        COMPONENT main
        USE_SOURCE_PERMISSIONS)
install(DIRECTORY ${CMAKE_SOURCE_DIR}/deploy/systemd/
        DESTINATION /usr/local/share/ossfs2/systemd
        COMPONENT main)
install(DIRECTORY ${CMAKE_SOURCE_DIR}/deploy/systemd/
        DESTINATION /usr/lib/systemd/system
        COMPONENT main
        FILES_MATCHING PATTERN "*.service" PATTERN "*.slice" PATTERN "*.target")
install(DIRECTORY ${CMAKE_SOURCE_DIR}/deploy/profiles/
        DESTINATION /usr/local/share/ossfs2/profiles
        COMPONENT main)
install(PROGRAMS
        ${CMAKE_SOURCE_DIR}/deploy/packaging/pre_upgrade.sh
        ${CMAKE_SOURCE_DIR}/deploy/packaging/post_upgrade.sh
        DESTINATION /usr/local/share/ossfs2/packaging
        COMPONENT main)

if (SEPARATE_DEBUG_SYMBOLS OR CPACK_GENERATOR)
  install(FILES ${CMAKE_BINARY_DIR}/ossfs2.debug DESTINATION 
    /usr/lib/debug/usr/local/bin COMPONENT debuginfo)
endif()

if (ENABLE_TESTING)
  enable_testing()
  set(test_static_deps ${static_deps})
  list(APPEND test_static_deps ${GOOGLETEST_LIBRARIES})

  include_directories(${GOOGLETEST_INCLUDE_DIRS})

  file(GLOB ossfs2_test_srcs RELATIVE "${PROJECT_SOURCE_DIR}" 
    src/fs/test/*.cpp
    src/fs/test/hdfs/*.cpp
    src/oss/clouddrive/test/*.cpp
    src/common/test/*.cpp
    src/test/*.cpp)

  file(GLOB ossfs2_clouddrive_test_srcs RELATIVE "${PROJECT_SOURCE_DIR}"
    src/oss/clouddrive/test/test_clouddrive*.cpp
    src/oss/clouddrive/test/test_s3_provider.cpp)

  list(REMOVE_ITEM ossfs2_test_srcs
    src/test/test_main.cpp
    ${ossfs2_clouddrive_test_srcs})

  # P0-4 + P2-4: Compile ALL test TUs (including src/fuse_adapter_ll.cpp and
  # src/options.cpp) at -O1/-O0 (-g1 under sanitizers, -g0 otherwise) while
  # keeping full -O2 on production Release ossfs2.
  if (ENABLE_ASAN OR ENABLE_UBSAN OR ENABLE_TSAN)
    set(_OSSFS_TEST_OPT_FLAGS -O1 -g1)
  elseif (OSSFS_ULTRA_FAST_BUILD AND NOT SEPARATE_DEBUG_SYMBOLS AND NOT CPACK_GENERATOR)
    set(_OSSFS_TEST_OPT_FLAGS -O0 -g0)
  else()
    set(_OSSFS_TEST_OPT_FLAGS -O1 -g0)
  endif()

  # External header dependencies needed before compiling test TUs (without
  # serializing test TU compilation behind libossfs2_common.a archiving).
  set(_OSSFS_TEST_EXT_DEPS CLI11 PhotonLibOS photon_patched JindoSDK)
  if (NOT OSSFS_CUSTOM_LIBFUSE)
    list(APPEND _OSSFS_TEST_EXT_DEPS libfuse)
  endif()
  if (TARGET ossfs_cares_static)
    list(APPEND _OSSFS_TEST_EXT_DEPS ossfs_cares_static)
  endif()
  if (TARGET ossfs_curl_static)
    list(APPEND _OSSFS_TEST_EXT_DEPS ossfs_curl_static)
  endif()
  if (actually_built)
    list(APPEND _OSSFS_TEST_EXT_DEPS ${actually_built})
  endif()

  # Shared object libraries so building the fast modular `ossfs2-test-clouddrive`
  # target and the full `ossfs2-test` suite never compiles CloudDrive or runtime
  # test TUs twice.
  add_library(ossfs2_test_runtime OBJECT
    src/test/test_main.cpp
    src/options.cpp
    src/fuse_adapter_ll.cpp)
  add_dependencies(ossfs2_test_runtime ${_OSSFS_TEST_EXT_DEPS})
  target_compile_options(ossfs2_test_runtime PRIVATE ${_OSSFS_TEST_OPT_FLAGS})
  target_compile_definitions(ossfs2_test_runtime PRIVATE
    OSSFS_VERSION_ID=${OSSFS_VERSION_ID})
  if (CURL_FOUND)
    target_include_directories(ossfs2_test_runtime PRIVATE ${CURL_INCLUDE_DIRS})
    target_compile_definitions(ossfs2_test_runtime PRIVATE
      OSSFS_HAVE_LIBCURL=1
      OSSFS_CURL_HAS_ASYNCH_DNS=${OSSFS_CURL_HAS_ASYNCH_DNS}
      OSSFS_CURL_HAS_CARES=${OSSFS_CURL_HAS_CARES})
  endif()
  if (_OSSFS_USE_HEAVY_POOL)
    set_target_properties(ossfs2_test_runtime PROPERTIES JOB_POOL_COMPILE heavy_compile)
  endif()

  add_library(ossfs2_test_clouddrive_objs OBJECT ${ossfs2_clouddrive_test_srcs})
  add_dependencies(ossfs2_test_clouddrive_objs ${_OSSFS_TEST_EXT_DEPS})
  target_compile_options(ossfs2_test_clouddrive_objs PRIVATE ${_OSSFS_TEST_OPT_FLAGS})
  target_compile_definitions(ossfs2_test_clouddrive_objs PRIVATE
    OSSFS_VERSION_ID=${OSSFS_VERSION_ID})
  if (CURL_FOUND)
    target_include_directories(ossfs2_test_clouddrive_objs PRIVATE ${CURL_INCLUDE_DIRS})
    target_compile_definitions(ossfs2_test_clouddrive_objs PRIVATE
      OSSFS_HAVE_LIBCURL=1
      OSSFS_CURL_HAS_ASYNCH_DNS=${OSSFS_CURL_HAS_ASYNCH_DNS}
      OSSFS_CURL_HAS_CARES=${OSSFS_CURL_HAS_CARES})
  endif()

  set(_OSSFS_TEST_BUILD_RPATH
    "${OSSFS_CURL_RPATH_PREFIX}${OSSFS_LIBFUSE_RPATH_PREFIX}${OSSFS_LIBURING_RPATH_PREFIX}$ORIGIN:${LIBFUSE_LIB_DIR}:${JINDOSDK_LIB_DIR}:$ORIGIN/${JINDOSDK_DIR_NAME}/lib")

  # Fast modular CloudDrive test binary (skips ByteFuse/TosFuse & HDFS test TUs).
  add_executable(ossfs2-test-clouddrive EXCLUDE_FROM_ALL
    $<TARGET_OBJECTS:ossfs2_test_runtime>
    $<TARGET_OBJECTS:ossfs2_test_clouddrive_objs>)
  add_dependencies(ossfs2-test-clouddrive PhotonLibOS)
  if (_OSSFS_USE_LINK_POOL)
    set_target_properties(ossfs2-test-clouddrive PROPERTIES JOB_POOL_LINK link_pool)
  endif()
  set_target_properties(ossfs2-test-clouddrive PROPERTIES
    BUILD_RPATH "${_OSSFS_TEST_BUILD_RPATH}")
  target_link_options(ossfs2-test-clouddrive PRIVATE
    -Wl,--gc-sections -Wl,--as-needed)
  target_link_libraries(ossfs2-test-clouddrive ossfs2_common ${test_static_deps}
    ${LIBFUSE_LIBRARIES} ${CURL_LIBRARIES} ${OSSFS_CARES_LINK_LIBS}
    ${OPENSSL_LIBRARIES} z rt dl pthread
    ${_OSSFS_STDLIB_LINK_FLAGS}
    -Wl,--exclude-libs,libssl.a:libcrypto.a)

  add_executable(ossfs2-test ${ossfs2_test_srcs}
    $<TARGET_OBJECTS:ossfs2_test_runtime>
    $<TARGET_OBJECTS:ossfs2_test_clouddrive_objs>)
  add_dependencies(ossfs2-test ${_OSSFS_TEST_EXT_DEPS})
  target_compile_options(ossfs2-test PRIVATE ${_OSSFS_TEST_OPT_FLAGS})
  if (_OSSFS_USE_LINK_POOL)
    set_target_properties(ossfs2-test PROPERTIES JOB_POOL_LINK link_pool)
  endif()
  set_target_properties(ossfs2-test PROPERTIES
    BUILD_RPATH "${_OSSFS_TEST_BUILD_RPATH}")
  target_compile_definitions(ossfs2-test PRIVATE
    OSSFS_VERSION_ID=${OSSFS_VERSION_ID})
  target_link_options(ossfs2-test PRIVATE
    -Wl,--gc-sections -Wl,--as-needed)
  target_link_libraries(ossfs2-test ossfs2_common ${test_static_deps}
    ${LIBFUSE_LIBRARIES} ${CURL_LIBRARIES} ${OSSFS_CARES_LINK_LIBS}
    ${OPENSSL_LIBRARIES} z rt dl pthread
    ${_OSSFS_STDLIB_LINK_FLAGS}
    -Wl,--exclude-libs,libssl.a:libcrypto.a)

  # P44-1 + P48-1: Optional 3-mode DNS timeout & curl_easy_cleanup probe linked
  # against the exact same libcurl + c-ares (+ static OpenSSL when needed) as ossfs2.
  if (CURL_FOUND)
    add_executable(curl_dns_probe test/dns_timeout/curl_dns_probe.c)
    if (TARGET ossfs_curl_static)
      add_dependencies(curl_dns_probe ossfs_curl_static)
    endif()
    if (TARGET ossfs_cares_static)
      add_dependencies(curl_dns_probe ossfs_cares_static)
    endif()
    set(_CURL_DNS_PROBE_SSL_LIBS "")
    if (ENABLE_STATIC_CARES_CURL OR TARGET ossfs_curl_static OR CURL_LIBRARIES MATCHES "\\.a$")
      if (TARGET openssl)
        add_dependencies(curl_dns_probe openssl)
      endif()
      set(_CURL_DNS_PROBE_SSL_LIBS ${OPENSSL_LIBRARIES})
    endif()
    set_target_properties(curl_dns_probe PROPERTIES
      INCLUDE_DIRECTORIES "${CURL_INCLUDE_DIRS}"
      BUILD_RPATH "${OSSFS_CURL_RPATH_PREFIX}${OSSFS_LIBURING_RPATH_PREFIX}$ORIGIN:${LIBFUSE_LIB_DIR}:${JINDOSDK_LIB_DIR}:$ORIGIN/${JINDOSDK_DIR_NAME}/lib")
    target_link_libraries(curl_dns_probe PRIVATE
      ${CURL_LIBRARIES} ${OSSFS_CARES_LINK_LIBS} ${_CURL_DNS_PROBE_SSL_LIBS}
      z rt dl pthread)
  endif()

  if (ENABLE_PCH AND NOT (CMAKE_VERSION VERSION_LESS 3.16))
    target_precompile_headers(ossfs2_test_clouddrive_objs PRIVATE
      <gtest/gtest.h>
      ${_OSSFS_PCH_HEADERS})
    target_precompile_headers(ossfs2-test PRIVATE
      <gtest/gtest.h>
      ${_OSSFS_PCH_HEADERS})
    message(STATUS "ENABLE_PCH=ON: enabled STL+PhotonLibOS+GTest precompiled headers on ossfs2-test")
  endif()

  # P44-5 + P0-5: Configurable parallel sharded CTest execution (`-DOSSFS_TEST_SHARDS=8`).
  set(_OSSFS_GTEST_SHARDS ${OSSFS_TEST_SHARDS})
  if (NOT _OSSFS_GTEST_SHARDS OR _OSSFS_GTEST_SHARDS LESS 1)
    set(_OSSFS_GTEST_SHARDS 4)
  endif()
  math(EXPR _OSSFS_GTEST_LAST_SHARD "${_OSSFS_GTEST_SHARDS} - 1")
  foreach(_shard RANGE 0 ${_OSSFS_GTEST_LAST_SHARD})
    add_test(NAME ossfs2_unit_tests_shard_${_shard}
      COMMAND ossfs2-test --config_file=/dev/null --gtest_brief=1 --gtest_filter=-*Ossfs2*Test.*:*Hdfs*Test.*)
    set_tests_properties(ossfs2_unit_tests_shard_${_shard} PROPERTIES
      COST 25
      TIMEOUT 120
      LABELS "unit;cpp"
      ENVIRONMENT "GTEST_TOTAL_SHARDS=${_OSSFS_GTEST_SHARDS};GTEST_SHARD_INDEX=${_shard}")
  endforeach()

  if (TARGET curl_dns_probe)
    add_test(NAME ossfs2_curl_dns_probe_info
      COMMAND curl_dns_probe --info)
    set_tests_properties(ossfs2_curl_dns_probe_info PROPERTIES
      COST 5
      TIMEOUT 15
      LABELS "dns;probe")
  endif()

  find_package(Python3 COMPONENTS Interpreter QUIET)
  if (Python3_FOUND)
    add_test(NAME ossfs2_tools_unit_tests
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/test/tools/test_tools_hermetic.py -v)
    set_tests_properties(ossfs2_tools_unit_tests PROPERTIES
      COST 10
      TIMEOUT 60
      LABELS "tools;hermetic")
    add_test(NAME ossfs2_cmake_contracts
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/test/tools/test_cmake_contracts.py -v)
    set_tests_properties(ossfs2_cmake_contracts PROPERTIES
      COST 5
      TIMEOUT 30
      LABELS "contracts;cmake")
    add_test(NAME ossfs2_ops_scripts_hermetic
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/test/tools/test_ops_scripts_hermetic.py -v)
    set_tests_properties(ossfs2_ops_scripts_hermetic PROPERTIES
      COST 10
      TIMEOUT 60
      LABELS "ops;hermetic"
      ENVIRONMENT "OSSFS2_BUILD_DIR=$<TARGET_FILE_DIR:ossfs2>")
  endif()
endif()

set(CPACK_COMPONENTS_ALL main debuginfo)
set(CPACK_PACKAGE_NAME "ossfs2")
set(CPACK_DEBUGINFO_PACKAGE_NAME "${CPACK_PACKAGE_NAME}-debuginfo")
set(CPACK_PACKAGE_VERSION "${OSSFS_VERSION_ID}")

set(CPACK_PACKAGE_DESCRIPTION "\
 This package includes OSSFS2: A High Performance OSS Posix Client.
 Commit ID: ${OSSFS_COMMIT_ID}")
set(CPACK_PACKAGE_DEBUGINFO_DESCRIPTION "\
 This package includes debuginfo of OSSFS2.
 Commit ID: ${OSSFS_COMMIT_ID}")

set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "OSSFS2: A High Performance OSS Posix Client") 

set(CPACK_PACKAGE_GROUP "Alibaba Cloud")
set(CPACK_PACKAGE_RELOCATABLE OFF)

set(CPACK_FILE_NAME "${CPACK_PACKAGE_NAME}_${CPACK_PACKAGE_VERSION}_linux_${ARCH}")
set(CPACK_DEBUGINFO_FILE_NAME 
  "${CPACK_PACKAGE_NAME}_debuginfo_${CPACK_PACKAGE_VERSION}_linux_${ARCH}")

if(CPACK_GENERATOR MATCHES "RPM")
  set(CPACK_RPM_COMPONENT_INSTALL ON)

  set(CPACK_RPM_PACKAGE_AUTOREQ OFF)
  set(CPACK_RPM_PACKAGE_RELEASE "1")
  set(CPACK_RPM_PACKAGE_REQUIRES "glibc >= 2.17, ca-certificates")
  set(CPACK_RPM_PACKAGE_SUMMARY "${CPACK_PACKAGE_DESCRIPTION_SUMMARY}")
  set(CPACK_RPM_PACKAGE_DESCRIPTION "${CPACK_PACKAGE_DESCRIPTION}")
  set(CPACK_RPM_PACKAGE_LICENSE "Commercial")
  set(CPACK_RPM_PACKAGE_GROUP "${CPACK_PACKAGE_GROUP}")

  set(CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST 
      "/usr"
      "/usr/local"
      "/usr/local/bin"
      "/usr/local/lib"
      "/usr/local/lib64"
      "/usr/local/share"
      "/usr/sbin"
      "/usr/lib"
      "/usr/lib/systemd"
      "/usr/lib/systemd/system"
      "/usr/lib/debug"
      "/usr/lib/debug/usr"
      "/usr/lib/debug/usr/local"
      "/usr/lib/debug/usr/local/bin")

  set(CPACK_RPM_MAIN_PACKAGE_NAME "${CPACK_PACKAGE_NAME}")
  set(CPACK_RPM_MAIN_FILE_NAME "${CPACK_FILE_NAME}.rpm")
  set(CPACK_RPM_MAIN_PRE_INSTALL_SCRIPT_FILE "${CMAKE_SOURCE_DIR}/deploy/packaging/pre_install.sh")
  set(CPACK_RPM_MAIN_POST_INSTALL_SCRIPT_FILE "${CMAKE_SOURCE_DIR}/deploy/packaging/post_install.sh")
  set(CPACK_RPM_MAIN_PRE_UNINSTALL_SCRIPT_FILE "${CMAKE_SOURCE_DIR}/deploy/packaging/pre_uninstall.sh")
  set(CPACK_RPM_MAIN_POST_UNINSTALL_SCRIPT_FILE "${CMAKE_SOURCE_DIR}/deploy/packaging/post_uninstall.sh")

  set(CPACK_RPM_DEBUGINFO_PACKAGE_NAME "${CPACK_PACKAGE_NAME}-debuginfo")
  set(CPACK_RPM_DEBUGINFO_FILE_NAME "${CPACK_DEBUGINFO_FILE_NAME}.rpm")
  set(CPACK_RPM_DEBUGINFO_PACKAGE_REQUIRES 
    "${CPACK_PACKAGE_NAME} = ${CPACK_PACKAGE_VERSION}-${CPACK_RPM_PACKAGE_RELEASE}")
  set(CPACK_COMPONENT_DEBUGINFO_DESCRIPTION "${CPACK_PACKAGE_DEBUGINFO_DESCRIPTION}")
endif()

if(CPACK_GENERATOR MATCHES "DEB")
  set(CPACK_DEB_COMPONENT_INSTALL ON)

  set(CPACK_DEBIAN_PACKAGE_DEPENDS "libc6 (>= 2.17), ca-certificates")
  set(CPACK_DEBIAN_PACKAGE_SUMMARY "${CPACK_PACKAGE_DESCRIPTION_SUMMARY}")
  string(CONCAT CPACK_DEBIAN_PACKAGE_DESCRIPTION 
    "${CPACK_PACKAGE_DESCRIPTION_SUMMARY}" "\n" "${CPACK_PACKAGE_DESCRIPTION}")
  set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
  set(CPACK_DEBIAN_PACKAGE_MAINTAINER "${CPACK_PACKAGE_GROUP}")

  set(CPACK_DEBIAN_MAIN_PACKAGE_NAME "${CPACK_PACKAGE_NAME}")
  set(CPACK_DEBIAN_MAIN_FILE_NAME "${CPACK_FILE_NAME}.deb")
  # P59 (N-P0-25): Debian dpkg ONLY executes maintainer scripts named literally
  # `preinst`, `postinst`, `prerm`, `postrm` (NOT `pre_install.sh`!). Stage
  # executable copies under standard Debian names so install/uninstall guards fire!
  file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/deb_ctrl")
  configure_file("${CMAKE_SOURCE_DIR}/deploy/packaging/pre_install.sh"
                 "${CMAKE_BINARY_DIR}/deb_ctrl/preinst" COPYONLY)
  configure_file("${CMAKE_SOURCE_DIR}/deploy/packaging/post_install.sh"
                 "${CMAKE_BINARY_DIR}/deb_ctrl/postinst" COPYONLY)
  configure_file("${CMAKE_SOURCE_DIR}/deploy/packaging/pre_uninstall.sh"
                 "${CMAKE_BINARY_DIR}/deb_ctrl/prerm" COPYONLY)
  configure_file("${CMAKE_SOURCE_DIR}/deploy/packaging/post_uninstall.sh"
                 "${CMAKE_BINARY_DIR}/deb_ctrl/postrm" COPYONLY)
  file(CHMOD
       "${CMAKE_BINARY_DIR}/deb_ctrl/preinst"
       "${CMAKE_BINARY_DIR}/deb_ctrl/postinst"
       "${CMAKE_BINARY_DIR}/deb_ctrl/prerm"
       "${CMAKE_BINARY_DIR}/deb_ctrl/postrm"
       PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE
                   GROUP_READ GROUP_EXECUTE
                   WORLD_READ WORLD_EXECUTE)
  set(CPACK_DEBIAN_MAIN_PACKAGE_CONTROL_EXTRA
    "${CMAKE_BINARY_DIR}/deb_ctrl/preinst;${CMAKE_BINARY_DIR}/deb_ctrl/postinst;${CMAKE_BINARY_DIR}/deb_ctrl/prerm;${CMAKE_BINARY_DIR}/deb_ctrl/postrm")

  set(CPACK_DEBIAN_DEBUGINFO_PACKAGE_NAME "${CPACK_PACKAGE_NAME}-dbg")
  set(CPACK_DEBIAN_DEBUGINFO_FILE_NAME "${CPACK_DEBUGINFO_FILE_NAME}.deb")
  set(CPACK_DEBIAN_DEBUGINFO_PACKAGE_DEPENDS 
    "${CPACK_PACKAGE_NAME} (= ${CPACK_PACKAGE_VERSION})")
  string(CONCAT CPACK_COMPONENT_DEBUGINFO_DESCRIPTION 
    "${CPACK_PACKAGE_DESCRIPTION_SUMMARY}" "\n" "${CPACK_PACKAGE_DEBUGINFO_DESCRIPTION}")
endif()

include(CPack)

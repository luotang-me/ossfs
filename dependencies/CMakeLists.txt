set(PRE_BUILT_DIR ${CMAKE_CURRENT_SOURCE_DIR}/pre-built)

# PhotonLibOS version (built from source in top-level CMakeLists.txt after
# openssl and aio are resolved, avoiding ABI/arch drift with OpenSSL 3.5+ LTS).
set(PHOTONLIBOS_REF v0.10.0 CACHE STRING "PhotonLibOS git ref" FORCE)

# liburing: build shared liburing.so from upstream axboe/liburing so libfuse3
# links against modern io_uring (including io_uring_set_iowait / NO_IOWAIT)
# bundled in /usr/local/lib64/ossfs2 without conflicting with system liburing2.
set(OSSFS_LIBURING_GIT_REPO "https://github.com/axboe/liburing.git" CACHE STRING
  "Git repository for building liburing from source")
set(OSSFS_LIBURING_GIT_TAG "liburing-2.15" CACHE STRING
  "Git tag or commit for liburing")

# P70 (G63-P1-30): Pin libfuse to a reproducible release tag by default
# instead of floating `master` (overridable via OSSFS_LIBFUSE_PREFIX or
# OSSFS_LIBFUSE_GIT_TAG).
set(OSSFS_LIBFUSE_GIT_REPO "https://github.com/libfuse/libfuse.git" CACHE STRING
  "Git repository for building libfuse from source")
set(OSSFS_LIBFUSE_GIT_TAG "fuse-3.17.1" CACHE STRING
  "Pinned git tag or commit for libfuse (defaults to fuse-3.17.1)")
option(OSSFS_LIBFUSE_UPDATE
  "Pull latest OSSFS_LIBFUSE_GIT_TAG on incremental rebuilds" OFF)

if (NOT OSSFS_LIBFUSE_PREFIX)
  find_program(MESON_EXECUTABLE meson REQUIRED)
  find_program(NINJA_EXECUTABLE ninja REQUIRED)
  if (DEFINED _OSSFS_EXTPROJ_JOBS AND _OSSFS_EXTPROJ_JOBS GREATER 0)
    set(_OSSFS_LIBURING_JOBS ${_OSSFS_EXTPROJ_JOBS})
  else()
    include(ProcessorCount)
    ProcessorCount(_OSSFS_LIBURING_JOBS)
    if (NOT _OSSFS_LIBURING_JOBS OR _OSSFS_LIBURING_JOBS EQUAL 0)
      set(_OSSFS_LIBURING_JOBS 4)
    endif()
  endif()

  set(LIBURING_INSTALL_DIR "${CMAKE_BINARY_DIR}/liburing-install")
  # P78 (G71-P2-16): Support optional offline OSSFS_DEPS_CACHE_DIR tarballs or
  # local mirrors for liburing & libfuse, and pass GIT_SUBMODULES "" so CMP0097
  # NEW skips unnecessary submodule fetches.
  set(_LIBURING_SOURCE_ARGS)
  if (OSSFS_DEPS_CACHE_DIR AND EXISTS "${OSSFS_DEPS_CACHE_DIR}/${OSSFS_LIBURING_GIT_TAG}.tar.gz")
    set(_LIBURING_LOCAL_URL "file://${OSSFS_DEPS_CACHE_DIR}/${OSSFS_LIBURING_GIT_TAG}.tar.gz")
    ossfs_guard_local_source_path("liburing" "${_LIBURING_LOCAL_URL}" "${CMAKE_BINARY_DIR}/liburing-prefix")
    set(_LIBURING_SOURCE_ARGS URL "${_LIBURING_LOCAL_URL}" UPDATE_DISCONNECTED ON)
  elseif (OSSFS_DEPS_CACHE_DIR AND EXISTS "${OSSFS_DEPS_CACHE_DIR}/liburing-${OSSFS_LIBURING_GIT_TAG}.tar.gz")
    set(_LIBURING_LOCAL_URL "file://${OSSFS_DEPS_CACHE_DIR}/liburing-${OSSFS_LIBURING_GIT_TAG}.tar.gz")
    ossfs_guard_local_source_path("liburing" "${_LIBURING_LOCAL_URL}" "${CMAKE_BINARY_DIR}/liburing-prefix")
    set(_LIBURING_SOURCE_ARGS URL "${_LIBURING_LOCAL_URL}" UPDATE_DISCONNECTED ON)
  elseif (OSSFS_DEPS_CACHE_DIR AND IS_DIRECTORY "${OSSFS_DEPS_CACHE_DIR}/liburing")
    ossfs_guard_cached_dir("liburing" "${OSSFS_DEPS_CACHE_DIR}/liburing"
      "${OSSFS_DEPS_CACHE_DIR}" "${CMAKE_BINARY_DIR}/liburing-prefix")
    set(_LIBURING_SOURCE_ARGS
      GIT_REPOSITORY "${OSSFS_DEPS_CACHE_DIR}/liburing"
      GIT_TAG "${OSSFS_LIBURING_GIT_TAG}"
      GIT_SHALLOW TRUE
      GIT_SUBMODULES "")
  else()
    set(_LIBURING_SOURCE_ARGS
      GIT_REPOSITORY "${OSSFS_LIBURING_GIT_REPO}"
      GIT_TAG "${OSSFS_LIBURING_GIT_TAG}"
      GIT_SHALLOW TRUE
      GIT_SUBMODULES "")
  endif()

  set(_LIBURING_ENV_CMD)
  if (ENABLE_CCACHE AND _CCACHE_PROG)
    set(_LIBURING_ENV_CMD ${CMAKE_COMMAND} -E env "CC=${_CCACHE_PROG} ${CMAKE_C_COMPILER}")
  endif()

  ExternalProject_Add(liburing
    PREFIX "${CMAKE_BINARY_DIR}/liburing-prefix"
    ${_LIBURING_SOURCE_ARGS}
    BUILD_IN_SOURCE 1
    CONFIGURE_COMMAND ${_LIBURING_ENV_CMD} ./configure
      "--prefix=${LIBURING_INSTALL_DIR}"
      "--libdir=${LIBURING_INSTALL_DIR}/lib"
      "--libdevdir=${LIBURING_INSTALL_DIR}/lib"
    BUILD_COMMAND make -C src -j${_OSSFS_LIBURING_JOBS} ENABLE_SHARED=1
    INSTALL_COMMAND sh -c
      "rm -rf '${LIBURING_INSTALL_DIR}' && make install ENABLE_SHARED=1"
    UPDATE_COMMAND ""
  )

  set(LIBFUSE_INSTALL_DIR "${CMAKE_BINARY_DIR}/libfuse-master")
  set(LIBFUSE_BUILD_DIR "${CMAKE_BINARY_DIR}/libfuse-build")
  if (OSSFS_LIBFUSE_UPDATE)
    set(_LIBFUSE_UPDATE_CMD
      git fetch --depth 1 origin "${OSSFS_LIBFUSE_GIT_TAG}" && git checkout -f FETCH_HEAD)
  else()
    set(_LIBFUSE_UPDATE_CMD "")
  endif()

  set(_LIBFUSE_SOURCE_ARGS)
  if (OSSFS_DEPS_CACHE_DIR AND EXISTS "${OSSFS_DEPS_CACHE_DIR}/${OSSFS_LIBFUSE_GIT_TAG}.tar.gz")
    set(_LIBFUSE_LOCAL_URL "file://${OSSFS_DEPS_CACHE_DIR}/${OSSFS_LIBFUSE_GIT_TAG}.tar.gz")
    ossfs_guard_local_source_path("libfuse" "${_LIBFUSE_LOCAL_URL}" "${CMAKE_BINARY_DIR}/libfuse-prefix")
    set(_LIBFUSE_SOURCE_ARGS URL "${_LIBFUSE_LOCAL_URL}" UPDATE_DISCONNECTED ON)
    set(_LIBFUSE_UPDATE_CMD "")
  elseif (OSSFS_DEPS_CACHE_DIR AND EXISTS "${OSSFS_DEPS_CACHE_DIR}/libfuse-${OSSFS_LIBFUSE_GIT_TAG}.tar.gz")
    set(_LIBFUSE_LOCAL_URL "file://${OSSFS_DEPS_CACHE_DIR}/libfuse-${OSSFS_LIBFUSE_GIT_TAG}.tar.gz")
    ossfs_guard_local_source_path("libfuse" "${_LIBFUSE_LOCAL_URL}" "${CMAKE_BINARY_DIR}/libfuse-prefix")
    set(_LIBFUSE_SOURCE_ARGS URL "${_LIBFUSE_LOCAL_URL}" UPDATE_DISCONNECTED ON)
    set(_LIBFUSE_UPDATE_CMD "")
  elseif (OSSFS_DEPS_CACHE_DIR AND IS_DIRECTORY "${OSSFS_DEPS_CACHE_DIR}/libfuse")
    ossfs_guard_cached_dir("libfuse" "${OSSFS_DEPS_CACHE_DIR}/libfuse"
      "${OSSFS_DEPS_CACHE_DIR}" "${CMAKE_BINARY_DIR}/libfuse-prefix")
    set(_LIBFUSE_SOURCE_ARGS
      GIT_REPOSITORY "${OSSFS_DEPS_CACHE_DIR}/libfuse"
      GIT_TAG "${OSSFS_LIBFUSE_GIT_TAG}"
      GIT_SHALLOW TRUE
      GIT_SUBMODULES "")
  else()
    set(_LIBFUSE_SOURCE_ARGS
      GIT_REPOSITORY "${OSSFS_LIBFUSE_GIT_REPO}"
      GIT_TAG "${OSSFS_LIBFUSE_GIT_TAG}"
      GIT_SHALLOW TRUE
      GIT_SUBMODULES "")
  endif()

  ExternalProject_Add(libfuse
    DEPENDS liburing
    PREFIX "${CMAKE_BINARY_DIR}/libfuse-prefix"
    ${_LIBFUSE_SOURCE_ARGS}
    CONFIGURE_COMMAND sh -c
      "rm -rf '${LIBFUSE_BUILD_DIR}' && PKG_CONFIG_PATH='${LIBURING_INSTALL_DIR}/lib/pkgconfig' '${MESON_EXECUTABLE}' setup '${LIBFUSE_BUILD_DIR}' '<SOURCE_DIR>' --prefix='${LIBFUSE_INSTALL_DIR}' --libdir=lib --buildtype=release -Dexamples=false -Dtests=false -Dutils=false -Duseroot=false -Dinitscriptdir= -Denable-io-uring=true '-Dc_link_args=-Wl,-rpath,\$ORIGIN:${LIBURING_INSTALL_DIR}/lib'"
    BUILD_COMMAND "${NINJA_EXECUTABLE}" -C "${LIBFUSE_BUILD_DIR}"
    INSTALL_COMMAND "${NINJA_EXECUTABLE}" -C "${LIBFUSE_BUILD_DIR}" install
    BUILD_BYPRODUCTS "${LIBFUSE_INSTALL_DIR}/lib/libfuse3.so"
    UPDATE_COMMAND "${_LIBFUSE_UPDATE_CMD}"
  )

  set(LIBURING_LIB_DIR "${LIBURING_INSTALL_DIR}/lib" PARENT_SCOPE)
  set(LIBFUSE_INCLUDE_DIRS "${LIBFUSE_INSTALL_DIR}/include" PARENT_SCOPE)
  set(LIBFUSE_LIBRARIES "${LIBFUSE_INSTALL_DIR}/lib/libfuse3.so" PARENT_SCOPE)
endif()

# process CLI11 (single-header v2.7.2; checks OSSFS_DEPS_CACHE_DIR, then pre-built, else official URL)
set(_CLI11_LOCAL "${PRE_BUILT_DIR}/CLI11/CLI11.hpp")
if (OSSFS_DEPS_CACHE_DIR AND EXISTS "${OSSFS_DEPS_CACHE_DIR}/CLI11.hpp")
  set(_CLI11_DEFAULT_URL "file://${OSSFS_DEPS_CACHE_DIR}/CLI11.hpp")
elseif (EXISTS "${_CLI11_LOCAL}")
  set(_CLI11_DEFAULT_URL "file://${_CLI11_LOCAL}")
else()
  set(_CLI11_DEFAULT_URL "https://github.com/CLIUtils/CLI11/releases/download/v2.7.2/CLI11.hpp")
endif()
set(CLI11_SOURCE "${_CLI11_DEFAULT_URL}" CACHE STRING "CLI11 v2.7.2 single-header URL or local path")

ExternalProject_Add(CLI11
  PREFIX "${CMAKE_BINARY_DIR}/CLI11-prefix"
  URL "${CLI11_SOURCE}"
  URL_HASH MD5=6db2875f367b04bcef6ba0a98c8a135c
  DOWNLOAD_NO_EXTRACT TRUE
  UPDATE_DISCONNECTED ON
  CONFIGURE_COMMAND ""
  BUILD_COMMAND ""
  INSTALL_COMMAND ${CMAKE_COMMAND} -E make_directory "${CMAKE_BINARY_DIR}/CLI11-2.7.2/include"
  COMMAND ${CMAKE_COMMAND} -E copy "<DOWNLOADED_FILE>" "${CMAKE_BINARY_DIR}/CLI11-2.7.2/include/CLI11.h"
  BUILD_BYPRODUCTS "${CMAKE_BINARY_DIR}/CLI11-2.7.2/include/CLI11.h"
)

set(CLI11_INCLUDE_DIRS ${CMAKE_BINARY_DIR}/CLI11-2.7.2/include PARENT_SCOPE)

# process JindoSDK
set(JINDOSDK_VERSION 6.10.4)
if (${ARCH} STREQUAL x86_64)
  set(JINDOSDK_URL file://${PRE_BUILT_DIR}/JindoSDK/jindosdk-${JINDOSDK_VERSION}-linux-x86_64.tar.gz)
  set(JINDOSDK_HASH MD5=e9fbcbef0ac433e5db8d2c98bb39b562)
elseif (${ARCH} STREQUAL aarch64)
  set(JINDOSDK_URL file://${PRE_BUILT_DIR}/JindoSDK/jindosdk-${JINDOSDK_VERSION}-linux-aarch64.tar.gz)
  set(JINDOSDK_HASH MD5=df807c22f9893b9e38743ccfb1dc5988)
endif ()

ExternalProject_Add(JindoSDK
  SOURCE_DIR ${CMAKE_BINARY_DIR}/jindosdk-${JINDOSDK_VERSION}-linux
  URL ${JINDOSDK_URL}
  URL_HASH ${JINDOSDK_HASH}
  CONFIGURE_COMMAND ""
  BUILD_COMMAND ""
  UPDATE_COMMAND ""
  INSTALL_COMMAND ""
  BUILD_BYPRODUCTS "${CMAKE_BINARY_DIR}/jindosdk-${JINDOSDK_VERSION}-linux/lib/libjindosdk_c.so"
)

set(JINDOSDK_INCLUDE_DIRS ${CMAKE_BINARY_DIR}/jindosdk-${JINDOSDK_VERSION}-linux/include PARENT_SCOPE)
set(JINDOSDK_LIBRARIES ${CMAKE_BINARY_DIR}/jindosdk-${JINDOSDK_VERSION}-linux/lib/libjindosdk_c.so PARENT_SCOPE)

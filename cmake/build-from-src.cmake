set(actually_built)

# P48-4 (aligned with TosFuse cmake/checkout_cached_source.cmake):
# Reject symlinked cache/source directories or tarballs escaping their expected
# root, and reject overlapping source/cache vs build/install directories.
function(ossfs_guard_cached_dir label dir_path expected_root build_dir)
  if (NOT dir_path)
    return()
  endif()
  if (IS_SYMLINK "${dir_path}")
    message(FATAL_ERROR
      "Refusing symlinked dependency cache/source directory for ${label}: ${dir_path}")
  endif()
  get_filename_component(_dir_real "${dir_path}" REALPATH)
  string(REGEX REPLACE "/+$" "" _dir_real "${_dir_real}")
  if (expected_root)
    if (IS_SYMLINK "${expected_root}")
      message(FATAL_ERROR
        "Refusing symlinked dependency root for ${label}: ${expected_root}")
    endif()
    get_filename_component(_root_real "${expected_root}" REALPATH)
    string(REGEX REPLACE "/+$" "" _root_real "${_root_real}")
    string(FIND "${_dir_real}/" "${_root_real}/" _inside_root)
    if (NOT _inside_root EQUAL 0)
      message(FATAL_ERROR
        "Cached source directory for ${label} (${dir_path} -> ${_dir_real}) escapes expected root ${_root_real}")
    endif()
  endif()
  if (build_dir)
    if (IS_SYMLINK "${build_dir}")
      message(FATAL_ERROR
        "Refusing symlinked build/install directory for ${label}: ${build_dir}")
    endif()
    get_filename_component(_build_real "${build_dir}" REALPATH)
    string(REGEX REPLACE "/+$" "" _build_real "${_build_real}")
    string(FIND "${_dir_real}/" "${_build_real}/" _dir_in_build)
    string(FIND "${_build_real}/" "${_dir_real}/" _build_in_dir)
    if (_dir_in_build EQUAL 0 OR _build_in_dir EQUAL 0)
      message(FATAL_ERROR
        "Dependency cache/source directory for ${label} (${_dir_real}) overlaps build/install directory (${_build_real})")
    endif()
  endif()
endfunction()

function(ossfs_guard_local_source_path dep_name source_url build_dir)
  if (build_dir AND IS_SYMLINK "${build_dir}")
    message(FATAL_ERROR
      "Refusing symlinked build/install directory for ${dep_name}: ${build_dir}")
  endif()
  if (NOT source_url)
    return()
  endif()

  set(_local_path "")
  if (source_url MATCHES "^file://(.*)$")
    set(_local_path "${CMAKE_MATCH_1}")
  elseif (NOT source_url MATCHES "^[a-zA-Z][a-zA-Z0-9+.-]*://")
    set(_local_path "${source_url}")
  else()
    return()
  endif()

  if (_local_path MATCHES "(^|/)\\.\\.(/|$)")
    message(FATAL_ERROR
      "Refusing parent traversal '..' in local dependency source for ${dep_name}: ${_local_path}")
  endif()
  string(REGEX REPLACE "/+" "/" _local_norm "${_local_path}")
  string(REGEX REPLACE "/+$" "" _local_norm "${_local_norm}")
  if (IS_SYMLINK "${_local_norm}")
    message(FATAL_ERROR
      "Refusing symlinked dependency source for ${dep_name}: ${_local_norm}")
  endif()

  get_filename_component(_local_real "${_local_norm}" REALPATH)
  string(REGEX REPLACE "/+$" "" _local_real "${_local_real}")

  # Ensure cached local tarballs/directories cannot escape OSSFS_DEPS_CACHE_DIR
  # or DEPS_SOURCE_DIR through intermediate symlinks.
  foreach(_expected_root IN ITEMS "${OSSFS_DEPS_CACHE_DIR}" "${DEPS_SOURCE_DIR}")
    if (_expected_root)
      string(REGEX REPLACE "/+" "/" _root_norm "${_expected_root}")
      string(REGEX REPLACE "/+$" "" _root_norm "${_root_norm}")
      string(FIND "${_local_norm}/" "${_root_norm}/" _lex_inside)
      if (_lex_inside EQUAL 0)
        if (IS_SYMLINK "${_root_norm}")
          message(FATAL_ERROR
            "Refusing symlinked dependency root for ${dep_name}: ${_root_norm}")
        endif()
        get_filename_component(_root_real "${_root_norm}" REALPATH)
        string(REGEX REPLACE "/+$" "" _root_real "${_root_real}")
        string(FIND "${_local_real}/" "${_root_real}/" _real_inside)
        if (NOT _real_inside EQUAL 0)
          message(FATAL_ERROR
            "Local dependency source for ${dep_name} (${_local_norm} -> ${_local_real}) escapes expected root ${_root_real}")
        endif()
      endif()
    endif()
  endforeach()

  if (build_dir)
    get_filename_component(_build_real "${build_dir}" REALPATH)
    string(REGEX REPLACE "/+$" "" _build_real "${_build_real}")
    string(FIND "${_local_real}/" "${_build_real}/" _src_in_build)
    string(FIND "${_build_real}/" "${_local_real}/" _build_in_src)
    if (_src_in_build EQUAL 0 OR _build_in_src EQUAL 0)
      message(FATAL_ERROR
        "Local dependency source for ${dep_name} (${_local_real}) overlaps build/install directory (${_build_real})")
    endif()
  endif()
endfunction()

function(build_from_src [dep])

  if (dep STREQUAL "gflags")
    ossfs_guard_local_source_path("gflags" "${GFLAGS_SOURCE}" "${PROJECT_BINARY_DIR}/gflags-prefix")
    if (CMAKE_BUILD_TYPE STREQUAL "Debug")
      set(POSTFIX "_debug")
    else()
      set(POSTFIX "")
    endif ()
    ExternalProject_Add(
            gflags
            URL ${GFLAGS_SOURCE}
            URL_HASH SHA256=1b5e0648d7b94021895086e65479b4eaca7935eecfffd7dd9512eb576181c53d
            UPDATE_DISCONNECTED ON
            CMAKE_ARGS ${_OSSFS_CCACHE_CMAKE_ARGS} -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE} -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DBUILD_TESTING=OFF
            BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR> -- -j${_OSSFS_EXTPROJ_JOBS}
            INSTALL_COMMAND ""
            BUILD_BYPRODUCTS "<BINARY_DIR>/lib/libgflags${POSTFIX}.a"
    )
    ExternalProject_Get_Property(gflags BINARY_DIR)
    set(GFLAGS_INCLUDE_DIRS ${BINARY_DIR}/include PARENT_SCOPE)
    set(GFLAGS_LIBRARIES ${BINARY_DIR}/lib/libgflags${POSTFIX}.a PARENT_SCOPE)

  elseif (dep STREQUAL "googletest")
    ossfs_guard_local_source_path("googletest" "${GOOGLETEST_SOURCE}" "${PROJECT_BINARY_DIR}/googletest-prefix")
    ExternalProject_Add(
            googletest
            URL ${GOOGLETEST_SOURCE}
            URL_HASH SHA256=6e3191c1455468b3fc35a417fb565c1c5071aee1b7e7f85e30cf48a98d37d8b5
            UPDATE_DISCONNECTED ON
            CMAKE_ARGS ${_OSSFS_CCACHE_CMAKE_ARGS} -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE} -DCMAKE_CXX_STANDARD=17 -DINSTALL_GTEST=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON
            BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR> -- -j${_OSSFS_EXTPROJ_JOBS}
            INSTALL_COMMAND ""
            BUILD_BYPRODUCTS "<BINARY_DIR>/lib/libgmock.a" "<BINARY_DIR>/lib/libgtest.a"
    )
    ExternalProject_Get_Property(googletest SOURCE_DIR)
    ExternalProject_Get_Property(googletest BINARY_DIR)
    set(GOOGLETEST_INCLUDE_DIRS ${SOURCE_DIR}/googletest/include ${SOURCE_DIR}/googlemock/include PARENT_SCOPE)
    set(GOOGLETEST_LIBRARIES ${BINARY_DIR}/lib/libgmock.a ${BINARY_DIR}/lib/libgtest.a PARENT_SCOPE)

  elseif (dep STREQUAL "openssl")
    set(BINARY_DIR ${PROJECT_BINARY_DIR}/openssl-build)
    ossfs_guard_local_source_path("openssl" "${OPENSSL_SOURCE}" "${BINARY_DIR}")
    # P78 (G71-P2-16): Propagate ccache compiler wrapper into OpenSSL ./config
    # when ENABLE_CCACHE=ON so non-CMake ExternalProjects also share ccache.
    set(_OPENSSL_ENV_CMD)
    if (ENABLE_CCACHE AND _CCACHE_PROG)
      set(_OPENSSL_ENV_CMD ${CMAKE_COMMAND} -E env "CC=${_CCACHE_PROG} ${CMAKE_C_COMPILER}")
    endif()
    # Only libssl.a/libcrypto.a and the public headers are consumed by the
    # project (statically linked, no openssl app/engines). Trim the build so we
    # skip compiling/linking the test, apps and fuzz programs, and skip the
    # manpage/HTML install that dominates `make install`. Fully reproducible.
    set(install_cmd
            "${CMAKE_COMMAND} -E copy_directory include/openssl ${BINARY_DIR}/include/openssl &&
             ${CMAKE_COMMAND} -E make_directory ${BINARY_DIR}/lib &&
             ${CMAKE_COMMAND} -E copy libcrypto.a ${BINARY_DIR}/lib/libcrypto.a &&
             ${CMAKE_COMMAND} -E copy libssl.a ${BINARY_DIR}/lib/libssl.a")
    ExternalProject_Add(
            openssl
            URL ${OPENSSL_SOURCE}
            URL_HASH SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
            UPDATE_DISCONNECTED ON
            BUILD_IN_SOURCE ON
            CONFIGURE_COMMAND ${_OPENSSL_ENV_CMD} ./config -fPIC --prefix=${BINARY_DIR} --openssldir=${BINARY_DIR} --libdir=lib enable-ktls no-shared no-tests
            BUILD_COMMAND make -j${_OSSFS_EXTPROJ_JOBS} build_libs
            INSTALL_COMMAND sh -c "${install_cmd}"
            BUILD_BYPRODUCTS "${BINARY_DIR}/lib/libssl.a" "${BINARY_DIR}/lib/libcrypto.a"
            LOG_CONFIGURE ON
            LOG_BUILD ON
            LOG_INSTALL ON
    )
    set(OPENSSL_ROOT_DIR ${BINARY_DIR} PARENT_SCOPE)
    set(OPENSSL_INCLUDE_DIRS ${BINARY_DIR}/include PARENT_SCOPE)
    set(OPENSSL_SSL_LIBRARY ${BINARY_DIR}/lib/libssl.a PARENT_SCOPE)
    set(OPENSSL_CRYPTO_LIBRARY ${BINARY_DIR}/lib/libcrypto.a PARENT_SCOPE)
    set(OPENSSL_LIBRARIES ${BINARY_DIR}/lib/libssl.a ${BINARY_DIR}/lib/libcrypto.a PARENT_SCOPE)
  
  elseif (dep STREQUAL "aio")
    set(BINARY_DIR ${PROJECT_BINARY_DIR}/aio-build)
    ossfs_guard_local_source_path("aio" "${AIO_SOURCE}" "${BINARY_DIR}")
    set(_AIO_CC_ARG)
    if (ENABLE_CCACHE AND _CCACHE_PROG)
      set(_AIO_CC_ARG "CC=${_CCACHE_PROG} ${CMAKE_C_COMPILER}")
    endif()
    ExternalProject_Add(
            aio
            URL ${AIO_SOURCE}
            URL_HASH SHA256=1c561c20670c5c09cc8437a622008c0693c6a7816c1f30332da3796953b2f454
            UPDATE_DISCONNECTED ON
            BUILD_IN_SOURCE ON
            CONFIGURE_COMMAND ""
            BUILD_COMMAND make ${_AIO_CC_ARG} prefix=${BINARY_DIR} install
            INSTALL_COMMAND ""
            BUILD_BYPRODUCTS "${BINARY_DIR}/lib/libaio.a"
    )
    set(AIO_INCLUDE_DIRS ${BINARY_DIR}/include PARENT_SCOPE)
    set(AIO_LIBRARIES ${BINARY_DIR}/lib/libaio.a PARENT_SCOPE)

  elseif (dep STREQUAL "cityhash")
    set(BINARY_DIR ${PROJECT_BINARY_DIR}/cityhash-build)
    ossfs_guard_local_source_path("cityhash" "${CITYHASH_SOURCE}" "${BINARY_DIR}")
    set(_CITYHASH_ENV_CMD)
    if (ENABLE_CCACHE AND _CCACHE_PROG)
      set(_CITYHASH_ENV_CMD ${CMAKE_COMMAND} -E env
        "CC=${_CCACHE_PROG} ${CMAKE_C_COMPILER}"
        "CXX=${_CCACHE_PROG} ${CMAKE_CXX_COMPILER}")
    endif()
    ExternalProject_Add(
            cityhash
            URL ${CITYHASH_SOURCE}
            URL_HASH SHA256=d92f8f386aa75055640572a25fc19969c62c314ac1796132b4665edcadce82d1
            UPDATE_DISCONNECTED ON
            BUILD_IN_SOURCE ON
            PATCH_COMMAND touch aclocal.m4 configure Makefile.in src/Makefile.in config.h.in
            CONFIGURE_COMMAND ${_CITYHASH_ENV_CMD} ./configure --build=${ARCH}-unknown-linux-gnu --prefix=${BINARY_DIR} --disable-shared
            BUILD_COMMAND make -j${_OSSFS_EXTPROJ_JOBS} all CXXFLAGS=-g\ -O3\ -fPIC
            INSTALL_COMMAND make install
            BUILD_BYPRODUCTS "${BINARY_DIR}/lib/libcityhash.a"
            LOG_CONFIGURE ON
            LOG_BUILD ON
            LOG_INSTALL ON
    )
    set(CITYHASH_INCLUDE_DIRS ${BINARY_DIR}/include PARENT_SCOPE)
    set(CITYHASH_LIBRARIES ${BINARY_DIR}/lib/libcityhash.a PARENT_SCOPE)
  endif ()

  list(APPEND actually_built ${dep})
  set(actually_built ${actually_built} PARENT_SCOPE)
endfunction()

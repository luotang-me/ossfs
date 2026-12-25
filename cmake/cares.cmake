# P25 (P2-6) + P31: Optional static c-ares + static libcurl CMake module
# (aligned with TosFuse cmake/cares.cmake). Guarantees deterministic
# non-blocking async DNS timeout isolation inside libcurl by disabling the
# threaded libc resolver (ENABLE_THREADED_RESOLVER=OFF) and linking libcares.a.
option(OSSFS_USE_STATIC_CARES "Prefer static libcares when available" OFF)
option(ENABLE_STATIC_CARES_CURL
  "Build or prefer static libcares.a + libcurl.a with ENABLE_THREADED_RESOLVER=OFF" OFF)

find_path(CARES_INCLUDE_DIR NAMES ares.h)
if(OSSFS_USE_STATIC_CARES OR ENABLE_STATIC_CARES_CURL)
  find_library(CARES_LIBRARY NAMES libcares.a cares)
else()
  find_library(CARES_LIBRARY NAMES cares)
endif()

if(ENABLE_STATIC_CARES_CURL AND NOT CARES_LIBRARY)
  set(CARES_SOURCE "" CACHE STRING "Optional c-ares source tarball/URL for static build")
  set(CARES_URL_HASH "" CACHE STRING "Optional SHA256=... hash for c-ares source tarball")
  if(CARES_SOURCE)
    set(_CARES_PREFIX "${CMAKE_BINARY_DIR}/cares-static-prefix")
    if(COMMAND ossfs_guard_local_source_path)
      ossfs_guard_local_source_path("c-ares" "${CARES_SOURCE}" "${_CARES_PREFIX}")
    endif()
    set(_CARES_URL_HASH_ARGS "")
    if(CARES_URL_HASH)
      set(_CARES_URL_HASH_ARGS URL_HASH "${CARES_URL_HASH}")
    endif()
    ExternalProject_Add(ossfs_cares_static
      PREFIX "${_CARES_PREFIX}"
      URL "${CARES_SOURCE}"
      ${_CARES_URL_HASH_ARGS}
      CMAKE_ARGS
        ${_OSSFS_CCACHE_CMAKE_ARGS}
        -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE}
        -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON
        -DCARES_STATIC=ON
        -DCARES_SHARED=OFF
        -DCARES_BUILD_TOOLS=OFF
        -DCARES_BUILD_TESTS=OFF
        -DCMAKE_INSTALL_PREFIX=${_CARES_PREFIX}/install
        -DCMAKE_INSTALL_LIBDIR=lib
      BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR> -- -j${_OSSFS_EXTPROJ_JOBS}
      BUILD_BYPRODUCTS "${_CARES_PREFIX}/install/lib/libcares.a"
    )
    set(CARES_INCLUDE_DIR "${_CARES_PREFIX}/install/include")
    file(MAKE_DIRECTORY "${CARES_INCLUDE_DIR}")
    set(CARES_LIBRARY "${_CARES_PREFIX}/install/lib/libcares.a")
    set(OSSFS_CURL_CARES_CMAKE_FLAGS
      "-DENABLE_ARES=ON"
      "-DENABLE_THREADED_RESOLVER=OFF"
      "-DCARES_INCLUDE_DIR=${CARES_INCLUDE_DIR}"
      "-DCARES_LIBRARY=${CARES_LIBRARY}")
  endif()
endif()

# P39-1 + P48-1 (TosFuse cmake/cares.cmake): Optional static libcurl
# ExternalProject built strictly against c-ares with ENABLE_THREADED_RESOLVER=OFF
# to eliminate curl#4852 blocking DNS teardown stalls, wired explicitly against
# the bundled static OpenSSL build when `TARGET openssl` is present.
if(ENABLE_STATIC_CARES_CURL)
  set(CURL_SOURCE "" CACHE STRING "Optional curl source tarball/URL for static c-ares libcurl build")
  set(CURL_URL_HASH "" CACHE STRING "Optional SHA256=... hash for curl source tarball")
  if(CURL_SOURCE AND CARES_INCLUDE_DIR AND CARES_LIBRARY)
    set(_CURL_URL_HASH_ARGS "")
    if(CURL_URL_HASH)
      set(_CURL_URL_HASH_ARGS URL_HASH "${CURL_URL_HASH}")
    endif()
    set(_CURL_STATIC_PREFIX "${CMAKE_BINARY_DIR}/curl-static-prefix")
    if(COMMAND ossfs_guard_local_source_path)
      ossfs_guard_local_source_path("curl" "${CURL_SOURCE}" "${_CURL_STATIC_PREFIX}")
    endif()
    set(_CURL_STATIC_DEPS "")
    if(TARGET ossfs_cares_static)
      list(APPEND _CURL_STATIC_DEPS ossfs_cares_static)
    endif()
    set(_CURL_STATIC_ENV "")
    set(_CURL_OPENSSL_CMAKE_ARGS "")
    if(TARGET openssl)
      list(APPEND _CURL_STATIC_DEPS openssl)
      list(APPEND _CURL_OPENSSL_CMAKE_ARGS "-DOPENSSL_USE_STATIC_LIBS=ON")
    endif()
    if(OPENSSL_ROOT_DIR)
      list(APPEND _CURL_OPENSSL_CMAKE_ARGS
        "-DOPENSSL_ROOT_DIR=${OPENSSL_ROOT_DIR}"
        "-DCMAKE_PREFIX_PATH=${OPENSSL_ROOT_DIR}")
      set(_CURL_SSL_INC "${OPENSSL_ROOT_DIR}/include")
      if(OPENSSL_INCLUDE_DIRS)
        set(_CURL_SSL_INC "${OPENSSL_INCLUDE_DIRS}")
      endif()
      set(_CURL_PKG_CONFIG_PATH "${OPENSSL_ROOT_DIR}/lib/pkgconfig")
      if(DEFINED ENV{PKG_CONFIG_PATH} AND NOT "$ENV{PKG_CONFIG_PATH}" STREQUAL "")
        set(_CURL_PKG_CONFIG_PATH "${_CURL_PKG_CONFIG_PATH}:$ENV{PKG_CONFIG_PATH}")
      endif()
      list(APPEND _CURL_STATIC_ENV
        "CPPFLAGS=-I${_CURL_SSL_INC}"
        "LDFLAGS=-L${OPENSSL_ROOT_DIR}/lib -ldl -lpthread"
        "PKG_CONFIG_PATH=${_CURL_PKG_CONFIG_PATH}")
      list(APPEND _CURL_OPENSSL_CMAKE_ARGS
        "-DCMAKE_EXE_LINKER_FLAGS=-L${OPENSSL_ROOT_DIR}/lib -ldl -lpthread")
    endif()
    if(OPENSSL_INCLUDE_DIRS)
      list(APPEND _CURL_OPENSSL_CMAKE_ARGS
        "-DOPENSSL_INCLUDE_DIR=${OPENSSL_INCLUDE_DIRS}")
    endif()
    if(OPENSSL_SSL_LIBRARY)
      list(APPEND _CURL_OPENSSL_CMAKE_ARGS
        "-DOPENSSL_SSL_LIBRARY=${OPENSSL_SSL_LIBRARY}")
    endif()
    if(OPENSSL_CRYPTO_LIBRARY)
      list(APPEND _CURL_OPENSSL_CMAKE_ARGS
        "-DOPENSSL_CRYPTO_LIBRARY=${OPENSSL_CRYPTO_LIBRARY}")
    endif()
    set(_CURL_STATIC_CMAKE_ARGS
      ${_OSSFS_CCACHE_CMAKE_ARGS}
      -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE}
      -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}
      -DCMAKE_POSITION_INDEPENDENT_CODE=ON
      -DCMAKE_INSTALL_PREFIX=${_CURL_STATIC_PREFIX}/install
      -DCMAKE_INSTALL_LIBDIR=lib
      -DBUILD_SHARED_LIBS=OFF
      -DBUILD_CURL_EXE=OFF
      -DBUILD_TESTING=OFF
      -DENABLE_ARES=ON
      -DENABLE_THREADED_RESOLVER=OFF
      -DCARES_INCLUDE_DIR=${CARES_INCLUDE_DIR}
      -DCARES_LIBRARY=${CARES_LIBRARY}
      -DCURL_USE_OPENSSL=ON
      -DCURL_DISABLE_LDAP=ON
      -DCURL_DISABLE_LDAPS=ON
      ${_CURL_OPENSSL_CMAKE_ARGS})
    if(_CURL_STATIC_ENV)
      set(_CURL_STATIC_CONFIGURE_ARGS
        CONFIGURE_COMMAND
          ${CMAKE_COMMAND} -E env ${_CURL_STATIC_ENV}
          ${CMAKE_COMMAND} -G "${CMAKE_GENERATOR}" ${_CURL_STATIC_CMAKE_ARGS} <SOURCE_DIR>)
    else()
      set(_CURL_STATIC_CONFIGURE_ARGS CMAKE_ARGS ${_CURL_STATIC_CMAKE_ARGS})
    endif()
    ExternalProject_Add(ossfs_curl_static
      PREFIX "${_CURL_STATIC_PREFIX}"
      URL "${CURL_SOURCE}"
      ${_CURL_URL_HASH_ARGS}
      DEPENDS ${_CURL_STATIC_DEPS}
      ${_CURL_STATIC_CONFIGURE_ARGS}
      BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR> -- -j${_OSSFS_EXTPROJ_JOBS}
      BUILD_BYPRODUCTS "${_CURL_STATIC_PREFIX}/install/lib/libcurl.a"
    )
    set(OSSFS_STATIC_CURL_INCLUDE_DIR "${_CURL_STATIC_PREFIX}/install/include")
    file(MAKE_DIRECTORY "${OSSFS_STATIC_CURL_INCLUDE_DIR}")
    set(OSSFS_STATIC_CURL_LIBRARY "${_CURL_STATIC_PREFIX}/install/lib/libcurl.a")
  endif()
endif()

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(CAres
  REQUIRED_VARS CARES_LIBRARY CARES_INCLUDE_DIR
)

if(CAres_FOUND AND NOT TARGET CAres::cares)
  file(MAKE_DIRECTORY "${CARES_INCLUDE_DIR}")
  add_library(CAres::cares UNKNOWN IMPORTED)
  set_target_properties(CAres::cares PROPERTIES
    IMPORTED_LOCATION "${CARES_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${CARES_INCLUDE_DIR}"
  )
  if(TARGET ossfs_cares_static)
    add_dependencies(CAres::cares ossfs_cares_static)
  endif()
endif()

set(OSSFS_CARES_LINK_LIBS "")
if(CAres_FOUND AND (OSSFS_USE_STATIC_CARES OR ENABLE_STATIC_CARES_CURL))
  set(OSSFS_CARES_LINK_LIBS CAres::cares)
  add_compile_definitions(OSSFS_HAVE_CARES=1)
elseif(ENABLE_STATIC_CARES_CURL AND NOT TARGET ossfs_cares_static)
  # P70 (G63-P1-30): Fail loudly instead of silently falling back to threaded
  # resolver when ENABLE_STATIC_CARES_CURL=ON is explicitly requested.
  message(FATAL_ERROR
    "ENABLE_STATIC_CARES_CURL=ON requested, but neither libcares.a nor CARES_SOURCE was provided")
endif()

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
  if(CARES_SOURCE)
    set(_CARES_PREFIX "${CMAKE_BINARY_DIR}/cares-static-prefix")
    ExternalProject_Add(ossfs_cares_static
      PREFIX "${_CARES_PREFIX}"
      URL "${CARES_SOURCE}"
      CMAKE_ARGS
        ${_OSSFS_CCACHE_CMAKE_ARGS}
        -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE}
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON
        -DCARES_STATIC=ON
        -DCARES_SHARED=OFF
        -DCARES_BUILD_TOOLS=OFF
        -DCARES_BUILD_TESTS=OFF
        -DCMAKE_INSTALL_PREFIX=${_CARES_PREFIX}/install
      BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR> -- -j${_OSSFS_EXTPROJ_JOBS}
    )
    set(CARES_INCLUDE_DIR "${_CARES_PREFIX}/install/include")
    set(CARES_LIBRARY "${_CARES_PREFIX}/install/lib/libcares.a")
    set(OSSFS_CURL_CARES_CMAKE_FLAGS
      "-DENABLE_ARES=ON"
      "-DENABLE_THREADED_RESOLVER=OFF"
      "-DCARES_INCLUDE_DIR=${CARES_INCLUDE_DIR}"
      "-DCARES_LIBRARY=${CARES_LIBRARY}")
  endif()
endif()

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(CAres
  REQUIRED_VARS CARES_LIBRARY CARES_INCLUDE_DIR
)

if(CAres_FOUND AND NOT TARGET CAres::cares)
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
endif()

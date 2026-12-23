# P25 (P2-6): Optional static c-ares CMake finder module (aligned with TosFuse
# cmake/cares.cmake) so distributions can link libcares.a for deterministic
# non-blocking async DNS timeout isolation inside libcurl.
option(OSSFS_USE_STATIC_CARES "Prefer static libcares when available" OFF)

find_path(CARES_INCLUDE_DIR NAMES ares.h)
if(OSSFS_USE_STATIC_CARES)
  find_library(CARES_LIBRARY NAMES libcares.a cares)
else()
  find_library(CARES_LIBRARY NAMES cares)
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
endif()

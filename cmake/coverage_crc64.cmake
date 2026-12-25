# P55 (P3-15) + P70 (G63-P1-30): Keep CRC64 hot-path compilation at -O2 even
# under coverage builds (ENABLE_COVERAGE=ON) on GCC/Clang so full-suite test
# execution never times out on unoptimized byte-wise CRC64 loops.
function(ossfs_apply_coverage_crc64_opt)
  if(ENABLE_COVERAGE AND (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang"))
    set(_all_crc_srcs ${ARGN}
      src/common/crc64_combine.h
      src/fs/disk_cache.cpp
      src/fs/file_writer.cpp
      src/oss/oss_store.cpp
      src/oss/clouddrive/cd_s3_upload.cpp
      src/oss/clouddrive/cd_s3_util.cpp)
    list(REMOVE_DUPLICATES _all_crc_srcs)
    foreach(_src ${_all_crc_srcs})
      if(_src MATCHES "\\.(c|cc|cpp|cxx)$")
        if(EXISTS "${CMAKE_SOURCE_DIR}/${_src}" OR EXISTS "${_src}")
          set_source_files_properties(${_src} PROPERTIES COMPILE_OPTIONS "-O2")
        endif()
      endif()
    endforeach()
  endif()
endfunction()

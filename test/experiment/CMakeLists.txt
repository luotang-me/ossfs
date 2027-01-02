cmake_minimum_required(VERSION 3.10)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(ossfs2_experiments LANGUAGES CXX)
    set(CMAKE_CXX_STANDARD 17)
    set(CMAKE_CXX_STANDARD_REQUIRED ON)
    set(CMAKE_CXX_EXTENSIONS OFF)
    if(NOT CMAKE_BUILD_TYPE)
        set(CMAKE_BUILD_TYPE Release)
    endif()
endif()

if(UNIX AND NOT APPLE)
    find_package(Threads REQUIRED)

    set(OSSFS_EXP_TARGETS
        fiemap_example
        io_uring_example
        mem_addr_translation_example
        shm_ring_demo
        zero_copy_io_demo
        direct_io_compare_demo
    )

    foreach(tgt IN LISTS OSSFS_EXP_TARGETS)
        add_executable(${tgt} ${tgt}.cpp)
        target_compile_features(${tgt} PRIVATE cxx_std_17)
        target_compile_options(${tgt} PRIVATE -Wall -Wextra -Werror)
        target_link_libraries(${tgt} PRIVATE Threads::Threads rt)
    endforeach()

    # Enable hardware Castagnoli CRC32C instructions where supported
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
        target_compile_options(shm_ring_demo PRIVATE -msse4.2)
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
        target_compile_options(shm_ring_demo PRIVATE -march=armv8-a+crc)
    endif()
endif()

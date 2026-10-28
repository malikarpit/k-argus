cmake_minimum_required(VERSION 3.28)
project(o16_envelope_structure LANGUAGES C CXX)
if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
    message(FATAL_ERROR "O16 requires assertion-enabled Debug")
endif()
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(Threads REQUIRED)
get_filename_component(REPO "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
set(ASSESS "${REPO}/services/kargus-assess")
add_executable(o16_envelope_structure
    test_envelope_structure.cpp
    "${ASSESS}/src/proto_decoder.cpp"
    "${ASSESS}/src/crypto/blake3.c"
    "${ASSESS}/src/crypto/blake3_dispatch.c"
    "${ASSESS}/src/crypto/blake3_portable.c")
target_include_directories(o16_envelope_structure PRIVATE "${ASSESS}/include")
target_compile_options(o16_envelope_structure PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Werror)
target_compile_definitions(o16_envelope_structure PRIVATE
    BLAKE3_USE_NEON=0 BLAKE3_NO_AVX512=1 BLAKE3_NO_AVX2=1 BLAKE3_NO_SSE41=1 BLAKE3_NO_SSE2=1
    O16_VECTOR_PATH="${CMAKE_CURRENT_SOURCE_DIR}/vectors.txt")
target_link_libraries(o16_envelope_structure PRIVATE OpenSSL::Crypto Threads::Threads)
enable_testing()
# Optional test-only owned watchdog launcher; default needs no custom environment.
# The evidence run supplies Python + task-local runtime_watch.py as a CMake list.
if(DEFINED O16_TEST_LAUNCHER)
    add_test(NAME o16_envelope_structure COMMAND ${O16_TEST_LAUNCHER} $<TARGET_FILE:o16_envelope_structure>)
else()
    add_test(NAME o16_envelope_structure COMMAND o16_envelope_structure)
endif()
set_tests_properties(o16_envelope_structure PROPERTIES TIMEOUT 10)

cmake_minimum_required(VERSION 3.28)
project(kargus_assess VERSION 1.0.0 LANGUAGES CXX)

find_package(Threads REQUIRED)

# ADR-0002 & ADR-0014: C++20 Analytical Core & DAG Engine
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# Strict compilation flags for safety and zero-warning policy
add_compile_options(
    -Wall
    -Wextra
    -Wpedantic
    -Wshadow
    -Wconversion
    -Wsign-conversion
    -Werror=return-type
)

# Optional AddressSanitizer and UndefinedBehaviorSanitizer
option(ENABLE_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
if(ENABLE_ASAN)
    message(STATUS "K-ARGUS Zone 2: AddressSanitizer & UBSan enabled")
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

# Include directories
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)

# Core analytical library
add_library(kargus_assess_core STATIC
    src/evidence_graph.cpp
    src/query_window.cpp
    src/baselines.cpp
    src/dag_engine.cpp
    src/independence.cpp
    src/ipc_server.cpp
    src/baseline_b0.cpp
    src/reconciler.cpp
)
target_include_directories(kargus_assess_core PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_link_libraries(kargus_assess_core PUBLIC Threads::Threads)

# Zone 2 Daemon Executable (Unprivileged nobody worker)
add_executable(kargus-assess
    src/main.cpp
)
target_link_libraries(kargus-assess PRIVATE
    kargus_assess_core
)

# Unit & Invariant Test Executables
enable_testing()
add_executable(kargus_assess_tests
    tests/test_dag.cpp
)
target_link_libraries(kargus_assess_tests PRIVATE
    kargus_assess_core
)

add_executable(kargus_b0_tests
    tests/test_b0.cpp
)
target_link_libraries(kargus_b0_tests PRIVATE
    kargus_assess_core
)

add_executable(kargus_evidence_graph_tests
    tests/test_evidence_graph.cpp
)
target_link_libraries(kargus_evidence_graph_tests PRIVATE
    kargus_assess_core
)

add_executable(kargus_query_window_tests
    tests/test_query_window.cpp
)
target_link_libraries(kargus_query_window_tests PRIVATE
    kargus_assess_core
)

add_executable(kargus_baselines_tests
    tests/test_baselines.cpp
)
target_link_libraries(kargus_baselines_tests PRIVATE
    kargus_assess_core
)

add_executable(kargus_dag_execution_tests
    tests/test_dag_execution.cpp
)
target_link_libraries(kargus_dag_execution_tests PRIVATE
    kargus_assess_core
)

add_executable(kargus_day07_integration_tests
    tests/test_day07_integration.cpp
)
target_link_libraries(kargus_day07_integration_tests PRIVATE
    kargus_assess_core
)

add_executable(kargus_independence_tests
    tests/test_independence_t1.cpp
)
target_link_libraries(kargus_independence_tests PRIVATE
    kargus_assess_core
)

# Day 16 / Phase ENG-15: Lock-Free Concurrency & Causal Graph Cycle Elimination
add_executable(test_lockfree_queue
    tests/test_lockfree_queue.cpp
)
target_link_libraries(test_lockfree_queue PRIVATE
    kargus_assess_core
)

add_executable(test_causal_cycle_detector
    tests/test_causal_cycle_detector.cpp
)
target_link_libraries(test_causal_cycle_detector PRIVATE
    kargus_assess_core
)

# Day 27: Continuous State Drift Reconciliation Engine & Negative Matrix
add_executable(test_reconciler
    tests/test_reconciler.cpp
)
target_link_libraries(test_reconciler PRIVATE
    kargus_assess_core
)

add_test(NAME kargus_dag_tests COMMAND kargus_assess_tests)
add_test(NAME kargus_b0_tests COMMAND kargus_b0_tests)
add_test(NAME kargus_evidence_graph_tests COMMAND kargus_evidence_graph_tests)
add_test(NAME kargus_query_window_tests COMMAND kargus_query_window_tests)
add_test(NAME kargus_baselines_tests COMMAND kargus_baselines_tests)
add_test(NAME kargus_dag_execution_tests COMMAND kargus_dag_execution_tests)
add_test(NAME kargus_day07_integration_tests COMMAND kargus_day07_integration_tests)
add_test(NAME kargus_independence_tests COMMAND kargus_independence_tests)
add_test(NAME test_lockfree_queue COMMAND test_lockfree_queue)
add_test(NAME test_causal_cycle_detector COMMAND test_causal_cycle_detector)
add_test(NAME test_reconciler COMMAND test_reconciler)


cmake_minimum_required(VERSION 3.28)
project(kargus_assess VERSION 1.0.0 LANGUAGES CXX C)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS Crypto)

# Historical note, superseded by owner acceptance on 2026-10-20:
# Provisional C++20 Zone 2 ingress/DAG implementation; ADR-0002 remains open.
# C++20 Zone 2 with Rust security process boundaries (ADR-0002, accepted 2026-10-20).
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
    -Werror=return-type
)
option(KARGUS_WARNINGS_AS_ERRORS "Reject all compiler warnings" ON)
if(KARGUS_WARNINGS_AS_ERRORS)
    add_compile_options(-Werror)
endif()

# Portable BLAKE3 configuration (pure C99, zero architecture-specific asm)
add_compile_definitions(
    BLAKE3_USE_NEON=0
    BLAKE3_NO_AVX512=1
    BLAKE3_NO_AVX2=1
    BLAKE3_NO_SSE41=1
    BLAKE3_NO_SSE2=1
)

# Optional AddressSanitizer and UndefinedBehaviorSanitizer
option(ENABLE_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(ENABLE_TSAN "Enable ThreadSanitizer in a separate build" OFF)
if(ENABLE_ASAN AND ENABLE_TSAN)
    message(FATAL_ERROR "ASan/UBSan and TSan require separate build directories")
endif()
if(ENABLE_ASAN)
    message(STATUS "K-ARGUS Zone 2: AddressSanitizer & UBSan enabled")
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()
if(ENABLE_TSAN)
    message(STATUS "K-ARGUS Zone 2: ThreadSanitizer enabled")
    add_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
    add_link_options(-fsanitize=thread)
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
    src/scm_engine.cpp
    src/fluid_queue.cpp
    src/counterfactual_evaluator.cpp
    src/consequence_certificate.cpp
    src/reconciler.cpp
    src/proto_decoder.cpp
    src/crdt.cpp
    src/reference_graph_oracle.cpp
    src/typed_service.cpp
    src/crypto/blake3.c
    src/crypto/blake3_dispatch.c
    src/crypto/blake3_portable.c
)
target_include_directories(kargus_assess_core PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_link_libraries(kargus_assess_core PUBLIC Threads::Threads OpenSSL::Crypto)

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

# ProtoDecoder Protobuf Wire Ingestion Test
add_executable(test_proto_decoder
    tests/test_proto_decoder.cpp
)
target_link_libraries(test_proto_decoder PRIVATE
    kargus_assess_core
)

# Epistemic delta-CRDT (delta-EMVR) and LWW Ban Test
add_executable(test_crdt
    tests/test_crdt.cpp
)
target_link_libraries(test_crdt PRIVATE
    kargus_assess_core
)

# Path C: Structural Causal Model (SCM) Graph Surgery Test
add_executable(kargus_scm_tests
    tests/test_scm_surgery.cpp
)
target_link_libraries(kargus_scm_tests PRIVATE
    kargus_assess_core
)

# Path C: Dynamic Fluid Queue Kinetics & Overflow Test
add_executable(kargus_fluid_queue_tests
    tests/test_fluid_queues.cpp
)
target_link_libraries(kargus_fluid_queue_tests PRIVATE
    kargus_assess_core
)

# Path C: Three-Tier Multi-Gate Counterfactual Action Evaluator Test
add_executable(kargus_counterfactual_tests
    tests/test_counterfactual_evaluator.cpp
)
target_link_libraries(kargus_counterfactual_tests PRIVATE
    kargus_assess_core
)

# Batch C04-B03: Graph View Separation & Bounded State Tests
add_executable(kargus_graph_separation_tests
    tests/test_graph_separation.cpp
)
target_link_libraries(kargus_graph_separation_tests PRIVATE
    kargus_assess_core
)

# Batch C07-B01: Admissible Evidence Graph & Permutation Invariance Tests
add_executable(kargus_c07_b01_tests
    tests/test_c07_b01_bounded_graph.cpp
)
target_link_libraries(kargus_c07_b01_tests PRIVATE
    kargus_assess_core
)

# Batch C07-B02: Reference Support Calculus & Failure Diversity Gate Tests
add_executable(kargus_c07_b02_tests
    tests/test_c07_b02_support_calculus.cpp
)
target_link_libraries(kargus_c07_b02_tests PRIVATE
    kargus_assess_core
)

# Batch C07-B03: Fusion Commutativity, Idempotence & Contradiction Tests
add_executable(kargus_c07_b03_tests
    tests/test_c07_b03_fusion_conflict.cpp
)
target_link_libraries(kargus_c07_b03_tests PRIVATE
    kargus_assess_core
)

# Batch C07-B04: Proposal Integration & Fair Baselines Tests
add_executable(kargus_c07_b04_tests
    tests/test_c07_b04_proposal_baselines.cpp
)
target_link_libraries(kargus_c07_b04_tests PRIVATE
    kargus_assess_core
)

# Batch C08-B01: Typed Service Equations & Input Provenance Tests
add_executable(kargus_c08_b01_tests
    tests/test_c08_b01_service_equations.cpp
)
target_link_libraries(kargus_c08_b01_tests PRIVATE
    kargus_assess_core
)

# Batch C08-B02: Queue Transition & Intervention Semantics Tests
add_executable(kargus_c08_b02_tests
    tests/test_c08_b02_queue_transitions.cpp
)
target_link_libraries(kargus_c08_b02_tests PRIVATE
    kargus_assess_core
)

# Batch C08-B03: Assurance Classes & Computation Budgets Tests
add_executable(kargus_c08_b03_tests
    tests/test_c08_b03_assurance_budgets.cpp
)
target_link_libraries(kargus_c08_b03_tests PRIVATE
    kargus_assess_core
)


# Assertions are acceptance oracles and often contain the test stimulus itself.
# Keep them active even for Release/RelWithDebInfo; the forced header makes any
# subsequent NDEBUG override a build failure instead of a hollow green test run.
get_property(KARGUS_BUILD_TARGETS DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(test_target IN LISTS KARGUS_BUILD_TARGETS)
    if(test_target MATCHES "^kargus_.*_tests$|^test_")
        target_compile_options(${test_target} PRIVATE
            -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
    endif()
endforeach()

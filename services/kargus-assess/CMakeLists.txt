cmake_minimum_required(VERSION 3.28)
project(kargus_assess VERSION 1.0.0 LANGUAGES CXX C)

if(APPLE AND NOT OPENSSL_ROOT_DIR)
    if(EXISTS "/opt/homebrew/opt/openssl@3")
        set(OPENSSL_ROOT_DIR "/opt/homebrew/opt/openssl@3")
    elseif(EXISTS "/usr/local/opt/openssl@3")
        set(OPENSSL_ROOT_DIR "/usr/local/opt/openssl@3")
    endif()
endif()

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
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../../crates/kargus-crypto/include)

find_library(KARGUS_CRYPTO_LIB
    NAMES kargus_crypto
    PATHS
        ${CMAKE_CURRENT_SOURCE_DIR}/../../target/release
        ${CMAKE_CURRENT_SOURCE_DIR}/../../target/debug
    NO_DEFAULT_PATH
)
if(NOT KARGUS_CRYPTO_LIB)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../target/release/libkargus_crypto.a")
        set(KARGUS_CRYPTO_LIB "${CMAKE_CURRENT_SOURCE_DIR}/../../target/release/libkargus_crypto.a")
    elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../target/debug/libkargus_crypto.a")
        set(KARGUS_CRYPTO_LIB "${CMAKE_CURRENT_SOURCE_DIR}/../../target/debug/libkargus_crypto.a")
    else()
        message(FATAL_ERROR "libkargus_crypto.a not found in target/release or target/debug")
    endif()
endif()

# Core analytical library
add_library(kargus_assess_core STATIC
    src/evidence_graph.cpp
    src/query_window.cpp
    src/baselines.cpp
    src/dag_engine.cpp
    src/independence.cpp
    src/local_support.cpp
    src/ipc_server.cpp
    src/local_replay.cpp
    src/local_v1_custody.cpp
    src/baseline_b0.cpp
    src/scm_engine.cpp
    src/fluid_queue.cpp
    src/counterfactual_evaluator.cpp
    src/consequence_certificate.cpp
    src/controlled_live_model.cpp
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
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../crates/kargus-crypto/include>
    $<INSTALL_INTERFACE:include>
)
target_link_libraries(kargus_assess_core PUBLIC Threads::Threads OpenSSL::Crypto ${KARGUS_CRYPTO_LIB})

# Zone 2 Daemon Executable (Unprivileged nobody worker)
add_executable(kargus-assess
    src/main.cpp
)
target_link_libraries(kargus-assess PRIVATE
    kargus_assess_core
)

# Unit & Invariant Test Executables
enable_testing()
add_executable(kargus_local_replay_tests tests/test_local_replay.cpp)
target_link_libraries(kargus_local_replay_tests PRIVATE kargus_assess_core)
add_test(NAME kargus_local_replay_tests COMMAND kargus_local_replay_tests)

add_executable(kargus_local_v1_custody_tests tests/test_local_v1_custody.cpp)
target_link_libraries(kargus_local_v1_custody_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_local_v1_custody_tests PRIVATE -UNDEBUG)
add_test(NAME kargus_local_v1_custody_tests COMMAND kargus_local_v1_custody_tests)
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

add_executable(kargus_b0_multimodal_tests
    tests/test_b0_multimodal.cpp
)
target_link_libraries(kargus_b0_multimodal_tests PRIVATE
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

# Explicit local demonstration adapter; excluded from production/default builds.
add_executable(kargus_demo_explain EXCLUDE_FROM_ALL ../../Display_unit/backend/native/explain.cpp)
target_link_libraries(kargus_demo_explain PRIVATE kargus_assess_core)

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

# Batch C08-B04: Consequence Certificate Binding & Action Selection Tests
add_executable(kargus_c08_b04_tests
    tests/test_c08_b04_certificate_binding.cpp
)
target_link_libraries(kargus_c08_b04_tests PRIVATE
    kargus_assess_core
)

add_test(NAME kargus_dag_tests COMMAND kargus_assess_tests)
add_test(NAME kargus_b0_tests COMMAND kargus_b0_tests)
add_test(NAME kargus_b0_multimodal_tests COMMAND kargus_b0_multimodal_tests)
add_test(NAME kargus_evidence_graph_tests COMMAND kargus_evidence_graph_tests)
add_test(NAME kargus_query_window_tests COMMAND kargus_query_window_tests)
add_test(NAME kargus_baselines_tests COMMAND kargus_baselines_tests)
add_test(NAME kargus_dag_execution_tests COMMAND kargus_dag_execution_tests)
add_test(NAME kargus_day07_integration_tests COMMAND kargus_day07_integration_tests)
add_test(NAME kargus_independence_tests COMMAND kargus_independence_tests)
add_test(NAME test_lockfree_queue COMMAND test_lockfree_queue)
add_test(NAME test_causal_cycle_detector COMMAND test_causal_cycle_detector)
add_test(NAME test_reconciler COMMAND test_reconciler)
add_test(NAME test_proto_decoder COMMAND test_proto_decoder)
add_test(NAME test_crdt COMMAND test_crdt)
add_test(NAME kargus_scm_tests COMMAND kargus_scm_tests)
add_test(NAME kargus_fluid_queue_tests COMMAND kargus_fluid_queue_tests)
add_test(NAME kargus_counterfactual_tests COMMAND kargus_counterfactual_tests)
add_test(NAME kargus_graph_separation_tests COMMAND kargus_graph_separation_tests)
add_test(NAME kargus_c07_b01_tests COMMAND kargus_c07_b01_tests)
add_test(NAME kargus_c07_b02_tests COMMAND kargus_c07_b02_tests)
add_test(NAME kargus_c07_b03_tests COMMAND kargus_c07_b03_tests)
add_test(NAME kargus_c07_b04_tests COMMAND kargus_c07_b04_tests)
add_test(NAME kargus_c08_b01_tests COMMAND kargus_c08_b01_tests)
add_test(NAME kargus_c08_b02_tests COMMAND kargus_c08_b02_tests)
add_test(NAME kargus_c08_b03_tests COMMAND kargus_c08_b03_tests)
add_test(NAME kargus_c08_b04_tests COMMAND kargus_c08_b04_tests)

add_executable(kargus_action_translation_tests tests/test_action_translation.cpp)
target_link_libraries(kargus_action_translation_tests PRIVATE kargus_assess_core)
add_test(NAME kargus_action_translation_tests COMMAND kargus_action_translation_tests)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_test(NAME kargus_action_schema_tests
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_action_schema.py"
        "$<TARGET_FILE:kargus_action_translation_tests>" "${CMAKE_CURRENT_SOURCE_DIR}/../..")

# Test fixtures belong to the source checkout, never the process working directory.
get_filename_component(KARGUS_DAY07_FIXTURE_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/../../contracts/fixtures/day-07" ABSOLUTE)
target_compile_definitions(kargus_day07_integration_tests PRIVATE
    KARGUS_DAY07_FIXTURE_DIR="${KARGUS_DAY07_FIXTURE_DIR}")

get_filename_component(KARGUS_FIXTURES_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/../../contracts/fixtures" ABSOLUTE)
target_compile_definitions(kargus_c07_b02_tests PRIVATE
    KARGUS_FIXTURES_DIR="${KARGUS_FIXTURES_DIR}")
target_compile_definitions(kargus_c07_b03_tests PRIVATE
    KARGUS_FIXTURES_DIR="${KARGUS_FIXTURES_DIR}")
target_compile_definitions(kargus_c07_b04_tests PRIVATE
    KARGUS_FIXTURES_DIR="${KARGUS_FIXTURES_DIR}")
target_compile_definitions(kargus_c08_b01_tests PRIVATE
    KARGUS_FIXTURES_DIR="${KARGUS_FIXTURES_DIR}")
target_compile_definitions(kargus_c08_b02_tests PRIVATE
    KARGUS_FIXTURES_DIR="${KARGUS_FIXTURES_DIR}")
target_compile_definitions(kargus_c08_b03_tests PRIVATE
    KARGUS_FIXTURES_DIR="${KARGUS_FIXTURES_DIR}")
target_compile_definitions(kargus_c08_b04_tests PRIVATE
    KARGUS_FIXTURES_DIR="${KARGUS_FIXTURES_DIR}")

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


# SN observation capacity/retention regressions use explicit checks in Release.
add_executable(kargus_observation_capacity_tests tests/test_observation_capacity.cpp)
target_link_libraries(kargus_observation_capacity_tests PRIVATE kargus_assess_core)
foreach(case file socket lifecycle history overflow lifetime invalid-exit preflight)
    add_test(NAME kargus_observation_capacity_${case} COMMAND kargus_observation_capacity_tests ${case})
endforeach()

find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_test(NAME kargus_observation_clock_tests COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_observation_clock.py)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_test(NAME kargus_local_v1_daemon_tests COMMAND ${Python3_EXECUTABLE} -B
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_local_v1_daemon.py $<TARGET_FILE:kargus-assess>)
    add_test(NAME kargus_d12_observed_daemon_tests COMMAND ${Python3_EXECUTABLE} -B
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_d12_observed_daemon.py $<TARGET_FILE:kargus-assess>)
endif()

# Ordered local v2 transaction state is separate from the retained legacy guard.
target_sources(kargus_assess_core PRIVATE src/local_v2_replay.cpp)
add_executable(kargus_local_v2_replay_tests tests/test_local_v2_replay.cpp)
target_link_libraries(kargus_local_v2_replay_tests PRIVATE kargus_assess_core)
add_test(NAME kargus_local_v2_replay_tests COMMAND kargus_local_v2_replay_tests)
add_executable(kargus_local_ipc_v2_tests tests/test_local_ipc_v2.cpp)
target_link_libraries(kargus_local_ipc_v2_tests PRIVATE kargus_assess_core)
add_test(NAME kargus_local_ipc_v2_tests COMMAND kargus_local_ipc_v2_tests)

add_test(NAME kargus_evidence_anchor_tests COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_evidence_anchor.py)

add_test(NAME kargus_receiving_capacity_tests COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_receiving_capacity.py)

add_test(NAME kargus_receiving_replay_capacity_tests COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_receiving_replay_capacity.py)

add_test(NAME kargus_receiving_failstop_tests COMMAND ${Python3_EXECUTABLE} -B ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_receiving_failstop.py)

# Compact history component; runtime integration remains a separate gate.
target_sources(kargus_assess_core PRIVATE src/retained_state.cpp)
add_executable(kargus_retained_state_tests tests/test_retained_state.cpp)
target_link_libraries(kargus_retained_state_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_retained_state_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
# Run each unchanged oracle independently; retain the same per-case deadline.
foreach(case
    reservation_duplicate_and_references
    immutable_revisions_pinning_and_reclaim
    exit_reservation_is_transactional_and_latest_revision_is_exact
    exit_preflight_rejects_unverified_unknown_wrong_clock_and_order
    lifetime_pair_reservation_is_atomic_and_has_no_fake_revision
    lifetime_view_reports_exact_exit_pins_and_missing_revision_without_allocation
    checkpoint_round_trip_preserves_slots_pins_clock_and_revision_identity
    checkpoint_rejects_corruption_truncation_wrong_boot_capacity_and_pending
    checkpoint_restore_handles_asymmetric_pool_capacities
    required_allocation_bytes_matches_small_and_high_capacity_arenas_without_allocating
    owned_revision_iteration_includes_exact_owned_reference
    reclaim_owned_passes_exact_revision_and_refusal_preserves_record
    more_than_sixty_thousand_lifetimes_and_bounded_accounting
    full_width_namespace_signer_scope_and_resource_limit
    resource_key_accepts_full_contract_length
    each_revision_keeps_its_resource_and_reuses_capacity
    anchor_hash_ignores_padding_bytes
    future_timestamps_do_not_poison_boottime_watermark
    index_hash_key_must_be_explicit_outside_test_configuration
    revision_reclaim_work_is_bounded_for_one_long_lifetime
    index_probe_budget_refuses_without_duplicate_aliasing
)
    add_test(NAME kargus_retained_state_${case}
        COMMAND kargus_retained_state_tests test_${case})
endforeach()

# Receiver-private bounded signed-byte archive; explicit assertion oracle.
target_sources(kargus_assess_core PRIVATE src/evidence_archive.cpp)
add_executable(kargus_evidence_archive_tests tests/test_evidence_archive.cpp)
target_link_libraries(kargus_evidence_archive_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_evidence_archive_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_evidence_archive_tests COMMAND kargus_evidence_archive_tests)

# Transactional receiver storage component: no runtime switch-over implied.
target_sources(kargus_assess_core PRIVATE src/receiving_store.cpp)
add_executable(kargus_receiving_store_tests tests/test_receiving_store.cpp)
target_link_libraries(kargus_receiving_store_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_receiving_store_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_receiving_store_tests COMMAND kargus_receiving_store_tests)

add_executable(kargus_f7_empirical_adversarial_tests tests/test_f7_empirical_adversarial.cpp)
target_link_libraries(kargus_f7_empirical_adversarial_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_f7_empirical_adversarial_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_f7_empirical_adversarial_tests COMMAND kargus_f7_empirical_adversarial_tests)

add_executable(kargus_f7_adversarial_stress tests/test_f7_adversarial_stress.cpp)
target_link_libraries(kargus_f7_adversarial_stress PRIVATE kargus_assess_core)
target_compile_options(kargus_f7_adversarial_stress PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_f7_adversarial_stress COMMAND kargus_f7_adversarial_stress)

# Canonical current process projection; immutable history remains separate.
add_executable(kargus_process_projection_tests tests/test_process_projection.cpp)
target_link_libraries(kargus_process_projection_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_process_projection_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
foreach(case reexec validation edges risk alias identity lifecycle capacity transaction allocation observations lifecycle_observation initial_fork digest retirement retirement_safety retirement_capacity storage checkpoint)
    add_test(NAME kargus_process_projection_${case}
        COMMAND kargus_process_projection_tests ${case})
endforeach()

# Receiving-state publication and bounded downstream work are distinct commits.
target_sources(kargus_assess_core PRIVATE src/runtime_receiving.cpp)
add_executable(kargus_runtime_receiving_tests tests/test_runtime_receiving.cpp)
target_link_libraries(kargus_runtime_receiving_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_runtime_receiving_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_runtime_receiving_tests COMMAND kargus_runtime_receiving_tests)

# Receiver-private transition journal. Runtime recovery requires all owners and
# analytic context to be restored; this component alone does not enable it.
target_sources(kargus_assess_core PRIVATE src/receiving_journal.cpp)
add_executable(kargus_receiving_journal_tests tests/test_receiving_journal.cpp)
target_link_libraries(kargus_receiving_journal_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_receiving_journal_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_receiving_journal_tests COMMAND kargus_receiving_journal_tests)

add_executable(kargus_receiving_checkpoint_tests tests/test_receiving_checkpoint.cpp)
target_link_libraries(kargus_receiving_checkpoint_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_receiving_checkpoint_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_receiving_checkpoint_tests COMMAND kargus_receiving_checkpoint_tests)

target_sources(kargus_assess_core PRIVATE src/receiving_owners.cpp)
add_executable(kargus_receiving_owners_tests tests/test_receiving_owners.cpp)
target_link_libraries(kargus_receiving_owners_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_receiving_owners_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_receiving_owners_tests COMMAND kargus_receiving_owners_tests)

target_sources(kargus_assess_core PRIVATE src/local_analytical_checkpoint.cpp)
add_executable(kargus_local_analytical_checkpoint_tests tests/test_local_analytical_checkpoint.cpp)
target_link_libraries(kargus_local_analytical_checkpoint_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_local_analytical_checkpoint_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_local_analytical_checkpoint_tests COMMAND kargus_local_analytical_checkpoint_tests)

target_sources(kargus_assess_core PRIVATE src/receiver_recovery.cpp)
add_executable(kargus_receiver_recovery_tests tests/test_receiver_recovery.cpp)
target_link_libraries(kargus_receiver_recovery_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_receiver_recovery_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_receiver_recovery_tests COMMAND kargus_receiver_recovery_tests)

target_sources(kargus_assess_core PRIVATE src/historical_verification.cpp)
add_executable(kargus_historical_verification_tests tests/test_historical_verification.cpp)
target_link_libraries(kargus_historical_verification_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_historical_verification_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_historical_verification_tests COMMAND kargus_historical_verification_tests)

target_sources(kargus_assess_core PRIVATE src/receiver_checkpoint.cpp src/durable_receiving.cpp src/receiver_admission_recovery.cpp)
add_executable(kargus_receiver_checkpoint_tests tests/test_receiver_checkpoint.cpp)
target_link_libraries(kargus_receiver_checkpoint_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_receiver_checkpoint_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_receiver_checkpoint_tests COMMAND kargus_receiver_checkpoint_tests)
# New combined-completion cases; all original checkpoint cases remain unchanged above.
add_test(NAME kargus_receiving_completion_checkpoint_tests COMMAND kargus_receiver_checkpoint_tests --completion-checkpoint)

# One observation contributes one causal risk mutation while retaining all rule outputs.
add_executable(kargus_observation_claim_tests tests/test_observation_claim.cpp)
target_link_libraries(kargus_observation_claim_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_observation_claim_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_observation_claim_tests COMMAND kargus_observation_claim_tests)

target_sources(kargus_assess_core PRIVATE src/assessment_record.cpp src/assessment_completion_log.cpp src/assessment_publication.cpp)
add_executable(kargus_assessment_record_tests tests/test_assessment_record.cpp)
target_link_libraries(kargus_assessment_record_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_assessment_record_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_assessment_record_tests COMMAND kargus_assessment_record_tests)

# Admission input and result-commit order are distinct under the full v2 window.
add_test(NAME kargus_completion_input_batch_tests COMMAND kargus_receiver_checkpoint_tests --completion-input-batch)
add_test(NAME kargus_completion_input_fifo_tests COMMAND kargus_receiver_checkpoint_tests --completion-input-fifo)
add_test(NAME kargus_completion_input_recovery_tests COMMAND kargus_receiver_checkpoint_tests --completion-input-recovery)

# New receiver completion transaction cases; original input/recovery cases stay unchanged.
add_test(NAME kargus_receiver_completion_tests COMMAND kargus_receiver_checkpoint_tests --receiver-completion)

# D07: Cryptographic Datapath FFI & Assessor Ingress Adversarial Stress Test (Milestone 3 Challenge)
add_executable(kargus_d07_adversarial_stress tests/test_d07_adversarial_stress.cpp)
target_link_libraries(kargus_d07_adversarial_stress PRIVATE kargus_assess_core)
target_compile_options(kargus_d07_adversarial_stress PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_d07_adversarial_stress COMMAND kargus_d07_adversarial_stress)

add_executable(kargus_mesh_ingress_tests tests/test_mesh_ingress.cpp)
target_sources(kargus_assess_core PRIVATE src/mesh_ingress.cpp)
target_sources(kargus_assess_core PRIVATE src/mesh_receiving.cpp)
target_link_libraries(kargus_mesh_ingress_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_mesh_ingress_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_mesh_ingress_tests COMMAND kargus_mesh_ingress_tests)


# D12/M1: same canonical projection used by the local-v1 receiver and signed replay.
add_executable(kargus_incident_projection_tests tests/test_incident_projection.cpp)
target_link_libraries(kargus_incident_projection_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_incident_projection_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_incident_projection_tests COMMAND kargus_incident_projection_tests)

# D12: observed process/resource relationships never imply a declared SCM model.
add_executable(kargus_dependency_views_tests tests/test_dependency_views.cpp)
target_link_libraries(kargus_dependency_views_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_dependency_views_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_dependency_views_tests COMMAND kargus_dependency_views_tests)

# Content-only inspection of an independently captured structural graph cut.
add_executable(d12_graph_snapshot_probe tools/d12_graph_snapshot_probe.cpp)
target_link_libraries(d12_graph_snapshot_probe PRIVATE kargus_assess_core)
add_executable(kargus_d12_graph_snapshot_probe_tests tests/test_d12_graph_snapshot_probe.cpp)
target_link_libraries(kargus_d12_graph_snapshot_probe_tests PRIVATE kargus_assess_core)
add_test(NAME kargus_d12_graph_snapshot_probe_tests COMMAND kargus_d12_graph_snapshot_probe_tests)

add_executable(d12_declared_topology_probe tools/d12_declared_topology_probe.cpp)
target_link_libraries(d12_declared_topology_probe PRIVATE kargus_assess_core)
add_executable(kargus_d12_declared_topology_probe_tests tests/test_d12_declared_topology_probe.cpp)
target_link_libraries(kargus_d12_declared_topology_probe_tests PRIVATE kargus_assess_core)
add_test(NAME kargus_d12_declared_topology_probe_tests COMMAND kargus_d12_declared_topology_probe_tests)

# D13/M1 support for original admitted evidence and an independently checked graph cut.
add_executable(d13_local_support tools/d13_local_support.cpp)
target_link_libraries(d13_local_support PRIVATE kargus_assess_core)
add_executable(kargus_d13_local_support_tests tests/test_d13_local_support.cpp)
target_link_libraries(kargus_d13_local_support_tests PRIVATE kargus_assess_core)
add_test(NAME kargus_d13_local_support_tests COMMAND kargus_d13_local_support_tests)
add_executable(d13_reference_probe tests/test_d13_reference_probe.cpp)
target_link_libraries(d13_reference_probe PRIVATE kargus_assess_core)
add_test(NAME kargus_d13_support_reference_tests COMMAND ${Python3_EXECUTABLE} -B
    ${CMAKE_CURRENT_SOURCE_DIR}/../../testbed/scripts/test_d13_support_reference.py
    --probe $<TARGET_FILE:d13_reference_probe>)

# D15/M1 uses a bounded declared model on the retained incident, without live authority.
add_executable(d15_local_consequence tools/d15_local_consequence.cpp)
target_link_libraries(d15_local_consequence PRIVATE kargus_assess_core)
add_executable(kargus_d15_local_consequence_tests tests/test_d15_local_consequence.cpp)
target_link_libraries(kargus_d15_local_consequence_tests PRIVATE kargus_assess_core)
add_test(NAME kargus_d15_local_consequence_tests COMMAND kargus_d15_local_consequence_tests)

# D16/M1: one bounded framed authority exchange, shared with the daemon sender.
target_sources(kargus_assess_core PRIVATE src/framed_exchange.cpp)
add_executable(kargus_framed_exchange_tests tests/test_framed_exchange.cpp)
target_link_libraries(kargus_framed_exchange_tests PRIVATE kargus_assess_core)
add_test(NAME kargus_framed_exchange_tests COMMAND kargus_framed_exchange_tests)
add_executable(kargus_authority_exchange_tests tests/test_authority_exchange.cpp)
target_link_libraries(kargus_authority_exchange_tests PRIVATE kargus_assess_core)
add_test(NAME kargus_authority_exchange_tests COMMAND kargus_authority_exchange_tests)
add_executable(d16_retained_proposal tools/d16_retained_proposal.cpp)
target_link_libraries(d16_retained_proposal PRIVATE kargus_assess_core)

add_executable(kargus_controlled_live_model_tests tests/test_controlled_live_model.cpp)
target_link_libraries(kargus_controlled_live_model_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_controlled_live_model_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_controlled_live_model_tests COMMAND kargus_controlled_live_model_tests)

target_sources(kargus_assess_core PRIVATE src/remote_projection.cpp)
add_executable(kargus_remote_projection_tests tests/test_remote_projection.cpp)
target_link_libraries(kargus_remote_projection_tests PRIVATE kargus_assess_core)
target_compile_options(kargus_remote_projection_tests PRIVATE
    -UNDEBUG -include "${CMAKE_CURRENT_SOURCE_DIR}/tests/assertions_enabled.hpp")
add_test(NAME kargus_remote_projection_tests COMMAND kargus_remote_projection_tests)

// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/reconciler.hpp"
#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sys/stat.h>
#include <unistd.h>

using namespace kargus::assess;

void test_baseline_converged() {
    DesiredSecurityState desired;
    desired.policy_epoch = 10;
    desired.valid_signature = true;
    desired.bpf_drop_rules["192.168.1.100/32"] = BpfDropRule{
        .cidr = "192.168.1.100/32",
        .prefixlen = 32,
        .lease_expiry_ns = 2'000'000'000ULL,
        .threat_reason = "ATTACK"
    };
    desired.cgroup_targets["/sys/fs/cgroup/kargus_suspect"] = CgroupTargetState{
        .cgroup_path = "/sys/fs/cgroup/kargus_suspect",
        .expected_frozen = true,
        .host_boot_uuid = "boot-1234",
        .expected_pid = 4096,
        .expected_pids = {}
    };
    desired.required_sockets = {"/run/kargus/obs.sock"};

    StateReconciler reconciler(desired);

    ObservedKernelState observed;
    observed.observation_timestamp_ns = 1'000'000'000ULL; // before expiry
    observed.active_kernel_epoch = 10;
    observed.active_bpf_rules["192.168.1.100/32"] = true;
    observed.cgroup_frozen_states["/sys/fs/cgroup/kargus_suspect"] = true;
    observed.cgroup_active_pids["/sys/fs/cgroup/kargus_suspect"] = 4096;
    observed.active_sockets = {"/run/kargus/obs.sock"};

    auto drift_class = reconciler.evaluate_drift(observed);
    assert(drift_class == DriftClass::Converged);
    (void)drift_class;

    auto proposal = reconciler.plan_repair(observed);
    assert(!proposal.has_value());
    std::cout << "[✓] test_baseline_converged passed\n";
}

void test_neg_drift_01_bpf_drop_missing() {
    DesiredSecurityState desired;
    desired.policy_epoch = 10;
    desired.valid_signature = true;
    desired.bpf_drop_rules["192.168.1.100/32"] = BpfDropRule{
        .cidr = "192.168.1.100/32",
        .prefixlen = 32,
        .lease_expiry_ns = 2'000'000'000ULL,
        .threat_reason = "ATTACK"
    };

    StateReconciler reconciler(desired);

    ObservedKernelState observed;
    observed.observation_timestamp_ns = 1'000'000'000ULL;
    observed.active_kernel_epoch = 10;
    // Missing from active_bpf_rules

    auto drift_class = reconciler.evaluate_drift(observed);
    assert(drift_class == DriftClass::AutoRepairable);
    (void)drift_class;

    auto proposal = reconciler.plan_repair(observed);
    assert(proposal.has_value());
    assert(proposal->action_type == RepairActionType::ReassertBpfXdpDrop);
    assert(proposal->target_resource == "192.168.1.100/32");
    std::cout << "[✓] test_neg_drift_01_bpf_drop_missing passed\n";
}

void test_neg_drift_02_unauthorized_cgroup_thaw() {
    DesiredSecurityState desired;
    desired.policy_epoch = 10;
    desired.valid_signature = true;
    desired.cgroup_targets["/sys/fs/cgroup/kargus_suspect"] = CgroupTargetState{
        .cgroup_path = "/sys/fs/cgroup/kargus_suspect",
        .expected_frozen = true,
        .host_boot_uuid = "boot-1234",
        .expected_pid = 4096,
        .expected_pids = {}
    };

    StateReconciler reconciler(desired);

    ObservedKernelState observed;
    observed.observation_timestamp_ns = 1'000'000'000ULL;
    observed.active_kernel_epoch = 10;
    observed.cgroup_frozen_states["/sys/fs/cgroup/kargus_suspect"] = false; // Thawed!
    observed.cgroup_active_pids["/sys/fs/cgroup/kargus_suspect"] = 4096;

    auto drift_class = reconciler.evaluate_drift(observed);
    assert(drift_class == DriftClass::AutoRepairable);
    (void)drift_class;

    auto proposal = reconciler.plan_repair(observed);
    assert(proposal.has_value());
    assert(proposal->action_type == RepairActionType::RefreezeCgroup);
    assert(proposal->target_resource == "/sys/fs/cgroup/kargus_suspect");
    std::cout << "[✓] test_neg_drift_02_unauthorized_cgroup_thaw passed\n";
}

void test_neg_drift_03_rogue_unanchored_pid() {
    DesiredSecurityState desired;
    desired.policy_epoch = 10;
    desired.valid_signature = true;
    desired.cgroup_targets["/sys/fs/cgroup/kargus_suspect"] = CgroupTargetState{
        .cgroup_path = "/sys/fs/cgroup/kargus_suspect",
        .expected_frozen = true,
        .host_boot_uuid = "boot-1234",
        .expected_pid = 4096,
        .expected_pids = {}
    };

    StateReconciler reconciler(desired);

    ObservedKernelState observed;
    observed.observation_timestamp_ns = 1'000'000'000ULL;
    observed.active_kernel_epoch = 10;
    observed.cgroup_frozen_states["/sys/fs/cgroup/kargus_suspect"] = true;
    observed.cgroup_active_pids["/sys/fs/cgroup/kargus_suspect"] = 9999; // Rogue unverified PID!

    auto drift_class = reconciler.evaluate_drift(observed);
    assert(drift_class == DriftClass::AmbiguousUnsafe);
    (void)drift_class;

    auto proposal = reconciler.plan_repair(observed);
    assert(proposal.has_value());
    assert(proposal->action_type == RepairActionType::TransitionSafeHold);
    std::cout << "[✓] test_neg_drift_03_rogue_unanchored_pid passed\n";
}

void test_neg_drift_04_corrupted_signature() {
    DesiredSecurityState desired;
    desired.policy_epoch = 10;
    desired.valid_signature = false; // Corrupted DSSE signature

    StateReconciler reconciler(desired);

    ObservedKernelState observed;
    observed.observation_timestamp_ns = 1'000'000'000ULL;

    auto drift_class = reconciler.evaluate_drift(observed);
    assert(drift_class == DriftClass::AmbiguousUnsafe);
    (void)drift_class;

    auto proposal = reconciler.plan_repair(observed);
    assert(proposal.has_value());
    assert(proposal->action_type == RepairActionType::TransitionSafeHold);
    std::cout << "[✓] test_neg_drift_04_corrupted_signature passed\n";
}

void test_neg_drift_05_stale_epoch() {
    DesiredSecurityState desired;
    desired.policy_epoch = 5; // Stale desired epoch
    desired.valid_signature = true;

    StateReconciler reconciler(desired);

    ObservedKernelState observed;
    observed.observation_timestamp_ns = 1'000'000'000ULL;
    observed.active_kernel_epoch = 8; // Kernel reality is ahead

    auto drift_class = reconciler.evaluate_drift(observed);
    assert(drift_class == DriftClass::AmbiguousUnsafe);
    (void)drift_class;
    std::cout << "[✓] test_neg_drift_05_stale_epoch passed\n";
}

void test_neg_drift_07_anti_flapping_hysteresis() {
    DesiredSecurityState desired;
    desired.policy_epoch = 10;
    desired.valid_signature = true;
    desired.cgroup_targets["/sys/fs/cgroup/kargus_suspect"] = CgroupTargetState{
        .cgroup_path = "/sys/fs/cgroup/kargus_suspect",
        .expected_frozen = true,
        .host_boot_uuid = "boot-1234",
        .expected_pid = 4096,
        .expected_pids = {}
    };

    StateReconciler reconciler(desired);
    std::string resource = "/sys/fs/cgroup/kargus_suspect";

    uint64_t t0 = 10'000'000'000ULL;
    // 1st mutation
    reconciler.record_mutation_event(resource, t0);
    // 2nd mutation after 100ms
    reconciler.record_mutation_event(resource, t0 + 100'000'000ULL);
    // 3rd mutation after 200ms
    reconciler.record_mutation_event(resource, t0 + 200'000'000ULL);

    // Now after 3 mutations within 5 seconds, flapping must be suppressed!
    bool suppressed = reconciler.is_flapping_suppressed(resource, t0 + 250'000'000ULL);
    assert(suppressed);
    (void)suppressed;

    // Observed thawed state should NOT generate RefreezeCgroup proposal during backoff
    ObservedKernelState observed;
    observed.observation_timestamp_ns = t0 + 250'000'000ULL;
    observed.active_kernel_epoch = 10;
    observed.cgroup_frozen_states[resource] = false;
    observed.cgroup_active_pids[resource] = 4096;

    auto proposal = reconciler.plan_repair(observed);
    // Auto-repair is suppressed
    assert(!proposal.has_value());
    std::cout << "[✓] test_neg_drift_07_anti_flapping_hysteresis passed\n";
}

void test_neg_drift_10_cgroup_vanished() {
    DesiredSecurityState desired;
    desired.policy_epoch = 10;
    desired.valid_signature = true;
    desired.cgroup_targets["/sys/fs/cgroup/vanished_target"] = CgroupTargetState{
        .cgroup_path = "/sys/fs/cgroup/vanished_target",
        .expected_frozen = true,
        .host_boot_uuid = "boot-1234",
        .expected_pid = 4096,
        .expected_pids = {}
    };

    StateReconciler reconciler(desired);

    ObservedKernelState observed;
    observed.observation_timestamp_ns = 1'000'000'000ULL;
    observed.active_kernel_epoch = 10;
    // vanished_target is not present in cgroup_frozen_states at all!

    auto drift_class = reconciler.evaluate_drift(observed);
    assert(drift_class == DriftClass::AmbiguousUnsafe);
    (void)drift_class;
    std::cout << "[✓] test_neg_drift_10_cgroup_vanished passed\n";
}

void test_neg_drift_11_kernel_error_detected() {
    DesiredSecurityState desired;
    desired.policy_epoch = 10;
    desired.valid_signature = true;

    StateReconciler reconciler(desired);

    ObservedKernelState observed;
    observed.observation_timestamp_ns = 1'000'000'000ULL;
    observed.kernel_error_detected = true;

    auto drift_class = reconciler.evaluate_drift(observed);
    assert(drift_class == DriftClass::AmbiguousUnsafe);
    (void)drift_class;
    std::cout << "[✓] test_neg_drift_11_kernel_error_detected passed\n";
}

void test_neg_drift_14_expired_rule_clean_purge() {
    DesiredSecurityState desired;
    desired.policy_epoch = 10;
    desired.valid_signature = true;
    desired.bpf_drop_rules["10.0.0.1/32"] = BpfDropRule{
        .cidr = "10.0.0.1/32",
        .prefixlen = 32,
        .lease_expiry_ns = 1'000'000'000ULL, // Expired at t=1s
        .threat_reason = "OLD_ATTACK"
    };

    StateReconciler reconciler(desired);

    ObservedKernelState observed;
    observed.observation_timestamp_ns = 2'000'000'000ULL; // Current time t=2s > expiry
    observed.active_kernel_epoch = 10;
    // Rule not active in kernel: since expired, should NOT trigger drift alert!

    auto drift_class = reconciler.evaluate_drift(observed);
    assert(drift_class == DriftClass::Converged);
    (void)drift_class;
    std::cout << "[✓] test_neg_drift_14_expired_rule_clean_purge passed\n";
}

void test_neg_drift_15_protected_cidr_veto() {
    DesiredSecurityState desired;
    desired.policy_epoch = 10;
    desired.valid_signature = true;
    desired.bpf_drop_rules["127.0.0.1/32"] = BpfDropRule{
        .cidr = "127.0.0.1/32",
        .prefixlen = 32,
        .lease_expiry_ns = 2'000'000'000ULL,
        .threat_reason = "INVALID_TARGET"
    };

    StateReconciler reconciler(desired);

    ObservedKernelState observed;
    observed.observation_timestamp_ns = 1'000'000'000ULL;
    observed.active_kernel_epoch = 10;

    auto proposal = reconciler.plan_repair(observed);
    // Dropping loopback 127.0.0.1 must be vetoed and not generated as a repair proposal
    assert(!proposal.has_value());
    std::cout << "[✓] test_neg_drift_15_protected_cidr_veto passed\n";
}

void test_legacy_backwards_compatibility() {
    StateReconciler reconciler;
    DeclarativePolicy p1;
    p1.rule_id = "drop_syn_flood";
    p1.cgroup_slice = "system.slice";
    p1.target_containment_tier = 1;
    reconciler.add_desired_policy(p1);
    assert(reconciler.desired_policy_count() == 1);

    KernelObservedState reality;
    reality.active_cgroup_slices.insert("system.slice");
    reality.active_bpf_lsm_rules["drop_syn_flood"] = 1;

    auto report = reconciler.reconcile_state(reality);
    assert(!report.drift_detected);
    assert(report.missing_policies.empty());
    std::cout << "[✓] test_legacy_backwards_compatibility passed\n";
}

void test_sec_kern_02_multi_process_hiding() {
    DesiredSecurityState desired;
    desired.policy_epoch = 10;
    desired.valid_signature = true;
    desired.cgroup_targets["/sys/fs/cgroup/kargus_suspect"] = CgroupTargetState{
        .cgroup_path = "/sys/fs/cgroup/kargus_suspect",
        .expected_frozen = true,
        .host_boot_uuid = "boot-1234",
        .expected_pid = 4096,
        .expected_pids = {}
    };

    StateReconciler reconciler(desired);

    // Multi-process hiding attack: rogue process 9999 hidden behind legitimate 4096
    ObservedKernelState observed;
    observed.observation_timestamp_ns = 1'000'000'000ULL;
    observed.active_kernel_epoch = 10;
    observed.cgroup_frozen_states["/sys/fs/cgroup/kargus_suspect"] = true;
    observed.cgroup_active_pids["/sys/fs/cgroup/kargus_suspect"] = 4096; // First PID is benign!
    observed.cgroup_all_pids["/sys/fs/cgroup/kargus_suspect"] = {4096, 9999}; // Multi-PID list contains rogue!

    auto drift_class = reconciler.evaluate_drift(observed);
    assert(drift_class == DriftClass::AmbiguousUnsafe);
    (void)drift_class;

    auto proposal = reconciler.plan_repair(observed);
    assert(proposal.has_value());
    assert(proposal->action_type == RepairActionType::TransitionSafeHold);
    std::cout << "[✓] test_sec_kern_02_multi_process_hiding passed\n";
}

void test_sec_kern_02_approved_multi_process_whitelist() {
    DesiredSecurityState desired;
    desired.policy_epoch = 10;
    desired.valid_signature = true;
    desired.cgroup_targets["/sys/fs/cgroup/kargus_workers"] = CgroupTargetState{
        .cgroup_path = "/sys/fs/cgroup/kargus_workers",
        .expected_frozen = true,
        .host_boot_uuid = "boot-1234",
        .expected_pid = 4096,
        .expected_pids = {4096, 4097, 4098} // Whitelist of approved worker processes
    };

    StateReconciler reconciler(desired);

    // All running processes are authorized in the whitelist
    ObservedKernelState observed;
    observed.observation_timestamp_ns = 1'000'000'000ULL;
    observed.active_kernel_epoch = 10;
    observed.cgroup_frozen_states["/sys/fs/cgroup/kargus_workers"] = true;
    observed.cgroup_active_pids["/sys/fs/cgroup/kargus_workers"] = 4096;
    observed.cgroup_all_pids["/sys/fs/cgroup/kargus_workers"] = {4096, 4097, 4098};

    auto drift_class = reconciler.evaluate_drift(observed);
    assert(drift_class == DriftClass::Converged);
    (void)drift_class;

    auto proposal = reconciler.plan_repair(observed);
    assert(!proposal.has_value());
    std::cout << "[✓] test_sec_kern_02_approved_multi_process_whitelist passed\n";
}

void test_procfs_stat_normal() {
    // Normal /proc/[pid]/stat line
    const char* stat = "4096 (kargus-node) S 1 4096 4096 0 0 4194304 100 0 0 0 10 20 0 0 20 0 1 0 125000 1000000 500 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0";
    uint64_t birth_ns = 0;
    std::string comm;
    bool ok = parse_procfs_stat_birth_time(stat, birth_ns, &comm);
    assert(ok);
    (void)ok;
    assert(comm == "kargus-node");
    assert(birth_ns > 0);
    // At USER_HZ=100 (10ms/tick), 125000 ticks = 1,250,000,000,000 ns
    // At any positive clock rate, birth_ns should be strictly positive and proportional
    assert(birth_ns >= 125'000'000'000ULL);
    std::cout << "[✓] test_procfs_stat_normal passed (birth_ns=" << birth_ns << ")\n";
}

void test_procfs_stat_cve_2018_1124_parenthesis_injection() {
    // Attacker crafts process name containing closing parenthesis and spoofed numbers:
    // "worker) 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 999999"
    // Naive parser scanning for first ')' halts at "worker)" and reads 999999 as starttime.
    // Secure parser scans from last ')' and reads genuine starttime (125000).
    const char* stat = "4096 (worker) 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 999999) S 1 4096 4096 0 0 4194304 100 0 0 0 10 20 0 0 20 0 1 0 125000 1000000 500";
    uint64_t birth_ns = 0;
    std::string comm;
    bool ok = parse_procfs_stat_birth_time(stat, birth_ns, &comm);
    assert(ok);
    (void)ok;
    assert(comm == "worker) 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 999999");
    
    // Normal baseline value at 125000 ticks
    uint64_t normal_birth_ns = 0;
    const char* normal_stat = "4096 (worker) S 1 4096 4096 0 0 4194304 100 0 0 0 10 20 0 0 20 0 1 0 125000 1000000 500";
    bool normal_ok = parse_procfs_stat_birth_time(normal_stat, normal_birth_ns);
    assert(normal_ok);
    (void)normal_ok;
    
    // Crucial check: birth_ns must equal the genuine starttime (125000 ticks), NOT 999999!
    assert(birth_ns == normal_birth_ns);
    std::cout << "[✓] test_procfs_stat_cve_2018_1124_parenthesis_injection passed\n";
}

void test_procfs_stat_malformed_inputs() {
    uint64_t birth_ns = 0;

    // 1. Null buffer
    assert(!parse_procfs_stat_birth_time(nullptr, birth_ns));

    // 2. Empty buffer
    assert(!parse_procfs_stat_birth_time("", birth_ns));

    // 3. Missing opening parenthesis
    assert(!parse_procfs_stat_birth_time("4096 worker) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 100", birth_ns));

    // 4. Missing closing parenthesis
    assert(!parse_procfs_stat_birth_time("4096 (worker S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 100", birth_ns));

    // 5. Inverted parentheses: ) before (
    assert(!parse_procfs_stat_birth_time("4096 )worker( S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 100", birth_ns));

    // 6. Insufficient tokens after ')' (< 20 fields)
    assert(!parse_procfs_stat_birth_time("4096 (worker) S 1 2 3 4 5", birth_ns));

    // 7. Non-numeric starttime
    assert(!parse_procfs_stat_birth_time("4096 (worker) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 notanumber", birth_ns));

    (void)birth_ns;
    std::cout << "[✓] test_procfs_stat_malformed_inputs passed\n";
}

void test_procfs_stat_nested_and_special_comm() {
    // Process name with spaces and nested parentheses
    const char* stat = "100 ((sh) [kworker/0:0] (daemon)) S 1 100 100 0 0 0 0 0 0 0 5 5 0 0 20 0 1 0 50000 1000";
    uint64_t birth_ns = 0;
    std::string comm;
    bool ok = parse_procfs_stat_birth_time(stat, birth_ns, &comm);
    assert(ok);
    (void)ok;
    assert(comm == "(sh) [kworker/0:0] (daemon)");
    assert(birth_ns > 0);
    std::cout << "[✓] test_procfs_stat_nested_and_special_comm passed\n";
}

void test_target_process_dead_pid() {
    auto info_dead = pin_and_inspect_target_process(9999999);
    assert(!info_dead.is_alive);
    (void)info_dead;

    auto info_zero = pin_and_inspect_target_process(0);
    assert(!info_zero.is_alive);
    (void)info_zero;
    std::cout << "[✓] test_target_process_dead_pid passed\n";
}

void test_target_process_live_pid() {
    uint32_t my_pid = static_cast<uint32_t>(::getpid());
    auto info = pin_and_inspect_target_process(my_pid);
    assert(info.is_alive);
    assert(info.pid == my_pid);
    assert(info.birth_time_ns > 0);
    assert(info.mnt_ns_id >= 4026531824ULL); // Linux 6.11+ PROC_MNT_INIT_INO = 0xEFFFFFF8
    (void)info;
    std::cout << "[✓] test_target_process_live_pid passed (pid=" << my_pid
              << ", birth_ns=" << info.birth_time_ns << ")\n";
}

void test_target_process_synthetic_root_and_cgroup() {
    std::filesystem::path mock_dir = std::filesystem::temp_directory_path() / "kargus_mock_proc_toctou2";
    std::filesystem::remove_all(mock_dir);
    std::filesystem::create_directories(mock_dir / "4096" / "ns");

    // Write mock stat file
    {
        std::ofstream ofs(mock_dir / "4096" / "stat");
        ofs << "4096 (worker) S 1 4096 4096 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0 777000 0 0 0 0 0 0 0 0 0 0\n";
    }

    // Write mock ns/mnt file
    {
        std::ofstream ofs(mock_dir / "4096" / "ns" / "mnt");
        ofs << "mock-mount-namespace-inode\n";
    }

    // Write mock cgroup file (cgroup v2 format)
    {
        std::ofstream ofs(mock_dir / "4096" / "cgroup");
        ofs << "0::/kargus_suspect\n";
    }

    // Test with matching expected cgroup
    auto info_match = pin_and_inspect_target_process(4096, "/sys/fs/cgroup/kargus_suspect", mock_dir.string());
    assert(info_match.is_alive);
    assert(info_match.comm == "worker");
    assert(info_match.birth_time_ns > 0);
    assert(info_match.in_expected_cgroup);
    (void)info_match;

    // Test with non-matching expected cgroup
    auto info_mismatch = pin_and_inspect_target_process(4096, "/sys/fs/cgroup/other_workload", mock_dir.string());
    assert(info_mismatch.is_alive);
    assert(!info_mismatch.in_expected_cgroup);
    (void)info_mismatch;

    // Clean up
    std::filesystem::remove_all(mock_dir);
    std::cout << "[✓] test_target_process_synthetic_root_and_cgroup passed\n";
}

void test_sec_flow_01_user_hz_parameterization() {
    const char* stat = "4096 (worker) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 15000";

    // 1. Standard 100 Hz (10ms/tick) -> 15000 ticks = 150,000,000,000 ns
    {
        uint64_t birth_ns = 0;
        bool ok = parse_procfs_stat_birth_time(stat, birth_ns, nullptr, 100);
        assert(ok);
        (void)ok;
        assert(birth_ns == 150'000'000'000ULL);
    }

    // 2. 250 Hz (4ms/tick) -> 15000 ticks = 60,000,000,000 ns
    {
        uint64_t birth_ns = 0;
        bool ok = parse_procfs_stat_birth_time(stat, birth_ns, nullptr, 250);
        assert(ok);
        (void)ok;
        assert(birth_ns == 60'000'000'000ULL);
    }

    // 3. 300 Hz (3.333ms/tick) -> 15000 ticks = 50,000,000,000 ns
    {
        uint64_t birth_ns = 0;
        bool ok = parse_procfs_stat_birth_time(stat, birth_ns, nullptr, 300);
        assert(ok);
        (void)ok;
        assert(birth_ns == 50'000'000'000ULL);
    }

    // 4. 1000 Hz (1ms/tick) -> 15000 ticks = 15,000,000,000 ns
    {
        uint64_t birth_ns = 0;
        bool ok = parse_procfs_stat_birth_time(stat, birth_ns, nullptr, 1000);
        assert(ok);
        (void)ok;
        assert(birth_ns == 15'000'000'000ULL);
    }

    // 5. 1024 Hz binary power
    {
        const char* stat_1024 = "4096 (worker) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 51200";
        uint64_t birth_ns = 0;
        bool ok = parse_procfs_stat_birth_time(stat_1024, birth_ns, nullptr, 1024);
        assert(ok);
        (void)ok;
        assert(birth_ns == 50'000'000'000ULL);
    }

    std::cout << "[✓] test_sec_flow_01_user_hz_parameterization passed\n";
}

void test_sec_flow_02_non_negative_duration_clamping() {
    // 1. Synthetic negative duration count (e.g. backward clock step)
    const int64_t negative_count = -100LL;
    const uint64_t clamped_negative = static_cast<uint64_t>(std::max<int64_t>(0, negative_count));
    assert(clamped_negative == 0ULL);
    (void)clamped_negative;

    // Direct unchecked cast would have produced ~18.4 * 10^18
    const uint64_t unchecked_underflow = static_cast<uint64_t>(negative_count);
    assert(unchecked_underflow == 18446744073709551516ULL);
    (void)unchecked_underflow;

    // 2. Normal positive duration
    const int64_t positive_count = 5000LL;
    const uint64_t clamped_positive = static_cast<uint64_t>(std::max<int64_t>(0, positive_count));
    assert(clamped_positive == 5000ULL);
    (void)clamped_positive;

    std::cout << "[✓] test_sec_flow_02_non_negative_duration_clamping passed\n";
}

void test_sec_priv_01_bpf_rule_file_audit() {
    namespace fs = std::filesystem;
    const uid_t current_uid = ::getuid();
    const fs::path test_dir = fs::temp_directory_path() / ("kargus_test_rules_" + std::to_string(::getpid()));

    auto cleanup = [&]() {
        std::error_code ec;
        fs::remove_all(test_dir, ec);
    };
    cleanup();
    fs::create_directories(test_dir);
    ::chmod(test_dir.c_str(), 0755);

    const std::string cidr = "192.168.1.100/32";
    const std::string sanitized_cidr = "192.168.1.100_32";
    const fs::path rule_path = test_dir / sanitized_cidr;

    // 1. Valid rule file
    {
        std::ofstream ofs(rule_path);
        ofs << "192.168.1.100/32 active\n";
        ofs.close();
        ::chmod(rule_path.c_str(), 0600);

        auto res = audit_bpf_drop_rule_file(test_dir.string(), cidr, current_uid);
        assert(res.is_valid);
        assert(!res.dir_compromised);
        assert(res.failure_reason.empty());
    }

    // 2. Empty touch spoof
    {
        std::ofstream ofs(rule_path, std::ios::trunc);
        ofs.close();
        ::chmod(rule_path.c_str(), 0600);

        auto res = audit_bpf_drop_rule_file(test_dir.string(), cidr, current_uid);
        assert(!res.is_valid);
        assert(!res.dir_compromised);
        assert(res.failure_reason == "Rule file is empty (touch spoof)");
    }

    // 3. Symlink rule spoof
    {
        fs::remove(rule_path);
        fs::create_symlink("/dev/null", rule_path);

        auto res = audit_bpf_drop_rule_file(test_dir.string(), cidr, current_uid);
        assert(!res.is_valid);
        assert(!res.dir_compromised);
        assert(res.failure_reason == "Rule file is a symbolic link");
        fs::remove(rule_path);
    }

    // 4. World-writable rule file
    {
        std::ofstream ofs(rule_path);
        ofs << "192.168.1.100/32 active\n";
        ofs.close();
        ::chmod(rule_path.c_str(), 0666);

        auto res = audit_bpf_drop_rule_file(test_dir.string(), cidr, current_uid);
        assert(!res.is_valid);
        assert(!res.dir_compromised);
        assert(res.failure_reason.find("permissions overly permissive") != std::string::npos);
    }

    // 5. Untrusted owner UID
    {
        ::chmod(rule_path.c_str(), 0600);
        auto res = audit_bpf_drop_rule_file(test_dir.string(), cidr, current_uid + 9999);
        assert(!res.is_valid);
        assert(res.dir_compromised); // directory itself failed UID check!
        assert(res.failure_reason == "Rules directory owned by untrusted UID");
    }

    // 6. Directory as symlink
    {
        const fs::path symlink_dir = fs::temp_directory_path() / ("kargus_symlink_dir_" + std::to_string(::getpid()));
        std::error_code ec;
        fs::remove(symlink_dir, ec);
        fs::create_directory_symlink(test_dir, symlink_dir);

        auto res = audit_bpf_drop_rule_file(symlink_dir.string(), cidr, current_uid);
        assert(!res.is_valid);
        assert(res.dir_compromised);
        assert(res.failure_reason == "Rules directory is a symbolic link");
        fs::remove(symlink_dir, ec);
    }

    // 7. World-writable directory
    {
        ::chmod(test_dir.c_str(), 0777);
        auto res = audit_bpf_drop_rule_file(test_dir.string(), cidr, current_uid);
        assert(!res.is_valid);
        assert(res.dir_compromised);
        assert(res.failure_reason == "Rules directory is world-writable");
        ::chmod(test_dir.c_str(), 0755);
    }

    // 8. Content mismatch / untrusted payload
    {
        std::ofstream ofs(rule_path, std::ios::trunc);
        ofs << "hello_world_garbage_data_without_cidr_or_action\n";
        ofs.close();
        ::chmod(rule_path.c_str(), 0600);

        auto res = audit_bpf_drop_rule_file(test_dir.string(), cidr, current_uid);
        assert(!res.is_valid);
        assert(!res.dir_compromised);
        assert(res.failure_reason == "Rule file content does not confirm target CIDR or active drop state");
    }

    // 9. Path traversal attempt
    {
        auto res = audit_bpf_drop_rule_file(test_dir.string(), "../../etc/shadow", current_uid);
        assert(!res.is_valid);
        assert(!res.dir_compromised);
        assert(res.failure_reason == "Invalid or traversing CIDR format");
    }

    cleanup();
    std::cout << "[✓] test_sec_priv_01_bpf_rule_file_audit passed (all 9 security vectors verified)\n";
}

int main() {
    std::cout << "--- Running StateReconciler Continuous Drift Tests ---\n";
    test_baseline_converged();
    test_neg_drift_01_bpf_drop_missing();
    test_neg_drift_02_unauthorized_cgroup_thaw();
    test_neg_drift_03_rogue_unanchored_pid();
    test_neg_drift_04_corrupted_signature();
    test_neg_drift_05_stale_epoch();
    test_neg_drift_07_anti_flapping_hysteresis();
    test_neg_drift_10_cgroup_vanished();
    test_neg_drift_11_kernel_error_detected();
    test_neg_drift_14_expired_rule_clean_purge();
    test_neg_drift_15_protected_cidr_veto();
    test_sec_kern_02_multi_process_hiding();
    test_sec_kern_02_approved_multi_process_whitelist();
    test_procfs_stat_normal();
    test_procfs_stat_cve_2018_1124_parenthesis_injection();
    test_procfs_stat_malformed_inputs();
    test_procfs_stat_nested_and_special_comm();
    test_target_process_dead_pid();
    test_target_process_live_pid();
    test_target_process_synthetic_root_and_cgroup();
    test_sec_flow_01_user_hz_parameterization();
    test_sec_flow_02_non_negative_duration_clamping();
    test_sec_priv_01_bpf_rule_file_audit();
    test_legacy_backwards_compatibility();
    std::cout << "All 24 StateReconciler tests passed successfully.\n";
    return 0;
}

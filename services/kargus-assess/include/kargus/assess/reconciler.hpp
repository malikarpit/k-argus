#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace kargus::assess {

/**
 * @brief Declarative Policy Specification (ADR-0014, INV-P12-10).
 * Defines target safe invariant state T_safe.
 */
struct DeclarativePolicy {
    std::string rule_id;
    std::string cgroup_slice;
    uint32_t target_containment_tier; // 0=E0, 1=E1(Freeze), etc.
    uint64_t expected_config_hash;
};

/**
 * @brief Active Kernel Reality observed via BPF maps and /sys/fs/cgroup.
 */
struct KernelObservedState {
    std::unordered_set<std::string> active_cgroup_slices;
    std::unordered_map<std::string, uint32_t> active_bpf_lsm_rules;
    std::unordered_map<std::string, bool> cgroup_freeze_states;
};

/**
 * @brief Drift Reconciliation Report.
 */
struct DriftReport {
    bool drift_detected = false;
    std::vector<std::string> missing_policies;
    std::vector<std::string> unexpected_policies;
    std::vector<std::string> state_divergences;
    uint64_t scan_duration_ns = 0;
    uint64_t scan_timestamp_ns = 0;
};

/**
 * @brief Continuous State Reconciler (Terraform/OpenTofu-Grade).
 * Evaluates symmetric difference Delta_drift = S_reality XOR T_safe.
 * SLA: scan_duration <= 5.0ms for 1,000 rules, CPU <= 0.1% (INV-P12-10).
 */
class StateReconciler {
public:
    StateReconciler() = default;

    void add_desired_policy(const DeclarativePolicy& policy);
    void clear_desired_policies();
    size_t desired_policy_count() const { return desired_policies_.size(); }

    DriftReport reconcile_state(const KernelObservedState& reality);

private:
    std::unordered_map<std::string, DeclarativePolicy> desired_policies_;
};

} // namespace kargus::assess

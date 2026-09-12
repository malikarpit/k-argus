#include "kargus/assess/reconciler.hpp"

namespace kargus::assess {

void StateReconciler::add_desired_policy(const DeclarativePolicy& policy) {
    desired_policies_[policy.rule_id] = policy;
}

void StateReconciler::clear_desired_policies() {
    desired_policies_.clear();
}

DriftReport StateReconciler::reconcile_state(const KernelObservedState& reality) {
    auto t0 = std::chrono::steady_clock::now();
    uint64_t now_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count()
    );

    DriftReport report;
    report.scan_timestamp_ns = now_ns;

    // Fast symmetric difference scan: compare desired policies vs kernel reality
    for (const auto& [rule_id, desired] : desired_policies_) {
        // 1. Verify BPF LSM rule presence
        auto bpf_it = reality.active_bpf_lsm_rules.find(rule_id);
        if (bpf_it == reality.active_bpf_lsm_rules.end()) {
            report.missing_policies.push_back(rule_id);
            report.drift_detected = true;
            continue;
        }

        // 2. Verify target containment tier matches active configuration
        if (bpf_it->second != desired.target_containment_tier) {
            report.state_divergences.push_back(
                "Tier divergence for rule " + rule_id +
                ": expected=" + std::to_string(desired.target_containment_tier) +
                ", active=" + std::to_string(bpf_it->second)
            );
            report.drift_detected = true;
        }

        // 3. Verify cgroup slice existence
        if (!desired.cgroup_slice.empty()) {
            if (reality.active_cgroup_slices.find(desired.cgroup_slice) == reality.active_cgroup_slices.end()) {
                report.state_divergences.push_back(
                    "Missing cgroup slice: " + desired.cgroup_slice + " for rule " + rule_id
                );
                report.drift_detected = true;
            }
        }
    }

    // 4. Reverse scan: verify no rogue / orphaned BPF LSM rules active in kernel (S_reality \ T_safe)
    for (const auto& [active_rule_id, active_tier] : reality.active_bpf_lsm_rules) {
        if (desired_policies_.find(active_rule_id) == desired_policies_.end()) {
            report.unexpected_policies.push_back(active_rule_id);
            report.state_divergences.push_back(
                "Unexpected active BPF LSM rule in kernel: " + active_rule_id +
                ", tier=" + std::to_string(active_tier)
            );
            report.drift_detected = true;
        }
    }

    auto t1 = std::chrono::steady_clock::now();
    report.scan_duration_ns = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()
    );

    return report;
}

} // namespace kargus::assess

// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <sys/types.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace kargus::assess {

/**
 * @brief Drift Classification (ADR-0014, ADR-0024).
 */
enum class DriftClass {
    Converged,           // S* == S_t (No drift)
    AutoRepairable,      // Reversible, pre-authorized corrective action (re-freeze, BPF rule re-assert)
    AmbiguousUnsafe      // Unrecognized delta, invalid signature, or rogue process -> SAFE_HOLD (E0)
};

/**
 * @brief Approved Reversible Repair Action Types.
 */
enum class RepairActionType {
    None,
    ReassertBpfXdpDrop,  // Re-insert dropped BPF LPM rule
    RefreezeCgroup,      // Re-freeze thawed suspect cgroup
    RebindIpcSocket,     // Re-create unlinked UDS socket
    TransitionSafeHold   // Fail-closed safe hold E0
};

/**
 * @brief Desired BPF Drop Rule specification.
 */
struct BpfDropRule {
    std::string cidr;
    uint32_t prefixlen{32};
    uint64_t lease_expiry_ns{0};
    std::string threat_reason;
};

/**
 * @brief Desired Cgroup Target State specification.
 */
struct CgroupTargetState {
    std::string cgroup_path;
    bool expected_frozen{true};
    std::string host_boot_uuid;
    uint32_t expected_pid{0};
    std::vector<uint32_t> expected_pids{}; // Optional whitelist of multiple authorized PIDs (SEC-KERN-02)
};

/**
 * @brief Desired Security State S* (ADR-0014).
 */
struct DesiredSecurityState {
    uint64_t policy_epoch{1};
    std::map<std::string, BpfDropRule> bpf_drop_rules;
    std::map<std::string, CgroupTargetState> cgroup_targets;
    std::vector<std::string> required_sockets;
    std::string policy_signature;
    bool valid_signature{true};
};

/**
 * @brief Physical Kernel Observed State S_t.
 */
struct ObservedKernelState {
    uint64_t observation_timestamp_ns{0};
    std::map<std::string, bool> active_bpf_rules;
    std::map<std::string, bool> cgroup_frozen_states;
    std::map<std::string, uint32_t> cgroup_active_pids;
    std::map<std::string, std::vector<uint32_t>> cgroup_all_pids; // Comprehensive list of all attached PIDs (SEC-KERN-02)
    std::vector<std::string> active_sockets;
    bool kernel_error_detected{false};
    uint64_t active_kernel_epoch{1};
};

/**
 * @brief Corrective Action Proposal CC_A (ADR-0023).
 */
struct DriftProposal {
    RepairActionType action_type{RepairActionType::None};
    std::string target_resource;
    std::string rationale;
    uint64_t policy_epoch{0};
    uint64_t generated_at_ns{0};
    std::string consequence_certificate_digest;
};

/**
 * @brief Legacy Declarative Policy Specification (ADR-0014, INV-P12-10).
 */
struct DeclarativePolicy {
    std::string rule_id;
    std::string cgroup_slice;
    uint32_t target_containment_tier{0}; // 0=E0, 1=E1(Freeze), etc.
    uint64_t expected_config_hash{0};
};

/**
 * @brief Legacy Active Kernel Reality observed via BPF maps and /sys/fs/cgroup.
 */
struct KernelObservedState {
    std::unordered_set<std::string> active_cgroup_slices;
    std::unordered_map<std::string, uint32_t> active_bpf_lsm_rules;
    std::unordered_map<std::string, bool> cgroup_freeze_states;
};

/**
 * @brief Legacy Drift Reconciliation Report.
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
 * @brief Parses Linux /proc/[pid]/stat content securely by anchoring to the last ')'
 * to prevent CVE-2018-1124 command name parenthesis injection (SEC-TOCTOU-01).
 *
 * @param stat_content Null-terminated /proc/[pid]/stat buffer.
 * @param out_birth_time_ns Output parameter for birth timestamp in nanoseconds.
 * @param out_comm Optional output parameter for extracted comm string.
 * @return true if valid and birth time parsed, false if malformed.
 */
bool parse_procfs_stat_birth_time(
    const char* stat_content,
    uint64_t& out_birth_time_ns,
    std::string* out_comm = nullptr,
    long clk_tck_override = 0
);

/**
 * @brief Verified process anchor and liveness coordinates (SEC-TOCTOU-02).
 */
struct TargetProcessAnchorInfo {
    uint32_t pid{0};
    uint64_t birth_time_ns{0};
    uint64_t mnt_ns_id{0};
    std::string comm;
    bool is_alive{false};
    bool in_expected_cgroup{false};
};

/**
 * @brief Safely pins and inspects target process anchor, defeating PID recycling races (SEC-TOCTOU-02).
 *
 * Pins process via pidfd_open on Linux (or fallback liveness check on non-Linux),
 * reads stat securely using parse_procfs_stat_birth_time, resolves mount namespace,
 * verifies cgroup membership, and re-checks liveness post-inspection.
 *
 * @param pid Host PID to inspect.
 * @param expected_cgroup Optional cgroup path to verify process membership.
 * @return TargetProcessAnchorInfo containing resolved anchor and liveness status.
 */
TargetProcessAnchorInfo pin_and_inspect_target_process(
    uint32_t pid,
    const std::string& expected_cgroup = "",
    const std::string& proc_root = "/proc"
);

/**
 * @brief Audit result for physical BPF LPM drop rule files (SEC-PRIV-01).
 */
struct BpfRuleAuditResult {
    bool is_valid{false};
    bool dir_compromised{false};
    std::string failure_reason;
};

/**
 * @brief Audits physical security and cryptographic / ownership integrity of BPF rule files (SEC-PRIV-01).
 *
 * Enforces zero-trust privilege boundaries:
 * 1. Directory Integrity: rules_dir must exist, be a directory (!S_ISLNK, S_ISDIR),
 *    owned by root (or expected_uid), and not world-writable ((mode & 0002) == 0).
 * 2. Path Traversal Defense: sanitized CIDR must not contain ".." or illegal characters.
 * 3. File Metadata Integrity: Rule file must be a regular file (!S_ISLNK, S_ISREG),
 *    owned by root (or expected_uid), non-writable by group/others ((mode & 0022) == 0).
 * 4. Bounded Non-Empty Size: 0 < size <= 4096 bytes (rejects 0-byte touch files).
 * 5. Secure File Descriptor Reading & Content Validation:
 *    Opened via O_RDONLY | O_NOFOLLOW | O_CLOEXEC, re-checked with fstat against inode race,
 *    and contents verified to contain target CIDR, sanitized CIDR, or canonical "active"/"DROP".
 *
 * @param rules_dir Directory containing rule state files (e.g. /run/kargus/rules).
 * @param cidr Network CIDR to audit (e.g. "192.168.1.100/32").
 * @param expected_uid Optional explicit UID to require (default: KARGUS_RULE_OWNER_UID env or 0/root).
 * @return BpfRuleAuditResult indicating validity, compromise status, and failure reason.
 */
BpfRuleAuditResult audit_bpf_drop_rule_file(
    const std::string& rules_dir,
    const std::string& cidr,
    std::optional<uid_t> expected_uid = std::nullopt
);

/**
 * @brief Continuous State Reconciler (Terraform/OpenTofu-Grade).
 * Evaluates asymmetric difference Delta_drift = S* \ominus S_t.
 * SLA: scan_duration <= 5.0ms for 1,000 rules, CPU <= 0.05% (INV-P12-10, INV-DRIFT-06).
 */
class StateReconciler {
public:
    StateReconciler() = default;
    explicit StateReconciler(DesiredSecurityState desired_state);

    // Core 7-stage safety reconciliation loop (ADR-0014, ADR-0024)
    DriftClass evaluate_drift(const ObservedKernelState& observed);

    // Generate signed proposal CC_A for Zone 3A authorization
    std::optional<DriftProposal> plan_repair(const ObservedKernelState& observed);

    // Anti-flapping hysteresis & rate bounding (ADR-0026)
    bool is_flapping_suppressed(const std::string& resource_id, uint64_t now_ns);
    void record_mutation_event(const std::string& resource_id, uint64_t now_ns);

    // Configuration
    void set_desired_state(DesiredSecurityState new_desired);
    const DesiredSecurityState& desired_state() const { return desired_; }
    void set_dwell_time_ns(uint64_t dwell_ns) { dwell_time_ns_ = dwell_ns; }
    void set_scan_interval_ms(uint32_t interval_ms) { scan_interval_ms_ = interval_ms; }

    uint64_t dwell_time_ns() const { return dwell_time_ns_; }
    uint32_t scan_interval_ms() const { return scan_interval_ms_; }

    // Legacy backwards compatibility methods
    void add_desired_policy(const DeclarativePolicy& policy);
    void clear_desired_policies();
    size_t desired_policy_count() const { return desired_policies_.size(); }
    DriftReport reconcile_state(const KernelObservedState& reality);

private:
    DesiredSecurityState desired_;
    uint64_t dwell_time_ns_{1'000'000'000ULL}; // 1.0 second dwell time (ADR-0026)
    uint32_t scan_interval_ms_{500};           // 500ms scan interval

    // Resource mutation history tracking for anti-flapping
    std::map<std::string, std::vector<uint64_t>> mutation_history_;
    std::map<std::string, uint64_t> backoff_until_ns_;

    // Legacy policies
    std::unordered_map<std::string, DeclarativePolicy> desired_policies_;
};

} // namespace kargus::assess

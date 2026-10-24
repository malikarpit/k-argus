#pragma once

#include <string>
#include <vector>
#include <array>
#include <cstdint>
#include <optional>
#include "kargus/assess/scm_engine.hpp"
#include "kargus/assess/assurance.hpp"
#include "kargus/assess/action_translation.hpp"

namespace kargus::assess {

/**
 * 5-Tuple Process Anchor for Certificate & Proposal (ADR-0017).
 */
struct WireProcessAnchor {
    std::string host_boot_uuid;
    std::string cgroup_uuid;
    uint64_t pidfd_birth_nsec{0};
    uint32_t host_pid{0};
    uint64_t mnt_ns_id{0};

    bool operator==(const WireProcessAnchor& other) const noexcept = default;
};

/**
 * Inaction Trajectory (C08-B04 / Problem 4 §8.8).
 * Represents counterfactual projection under do(Inaction) / do(∅).
 * Proves SAFE_HOLD does NOT mean the threat is harmless.
 */
struct InactionTrajectory {
    double uncontained_threat_severity{0.0};   // Threat severity under inaction ∈ [0, 1]
    double projected_cascade_probability{0.0};  // Cascade risk if unchecked ∈ [0, 1]
    double projected_availability_loss{0.0};    // Predicted availability damage ∈ [0, 1]
    size_t projected_compromised_nodes{0};      // Downstream nodes reached
    uint64_t time_to_critical_compromise_us{0}; // Estimated time until critical breach
    bool threat_remains_active{true};           // Inaction does NOT neutralize the threat!
    std::string trajectory_summary;
};

/**
 * Certificate Verification Result Code (Receiving-Boundary Gate, ADR-0020).
 */
enum class CertificateVerificationStatus : uint8_t {
    ADMIT = 0,
    REJECT_EXPIRED = 1,
    REJECT_DIGEST_MISMATCH = 2,
    REJECT_FIELD_MISMATCH_TARGET = 3,
    REJECT_FIELD_MISMATCH_ACTION = 4,
    REJECT_FIELD_MISMATCH_SCOPE = 5,
    REJECT_EMPTY_SAFE_SET = 6,
    REJECT_UNPROVED_GUARANTEE = 7,
    REJECT_CRITICAL_SERVICE_VETO = 8,
    REJECT_SLO_BREACH = 9,
    REJECT_HUMAN_OVERRIDE_REQUIRED = 10,
    REJECT_VERSION_UNSUPPORTED = 11
};

/**
 * Typed Consequence Certificate (C08-B04 / ADR-0004 / ADR-0020 / Problem 4 §8.8).
 * Cryptographically binds all 9 canonical elements:
 * 1. Target (Process anchor & Node ID)
 * 2. Action (Internal type & Wire type)
 * 3. Scope (Downstream affected count, list, blast radius)
 * 4. Evidence (Supporting evidence IDs & digest)
 * 5. State (State digest, evaluation timestamp)
 * 6. Model (SCM model version, graph hash)
 * 7. Uncertainty (Nominal loss, robust worst-case, declared numerical error, parameter interval)
 * 8. Validity (Valid from/until, lease duration)
 * 9. Guarantee (Guarantee type, Assurance class, is_proved, is_executable, safe_set_empty, require_human_override)
 * Plus Inaction Trajectory contrast.
 */
struct TypedConsequenceCertificate {
    uint32_t certificate_version{2};
    std::string certificate_id; // UUIDv4

    // 1. Target
    std::string target_node_id;
    WireProcessAnchor target_process;

    // 2. Action
    ContainmentActionType internal_action{ContainmentActionType::SAFE_HOLD};
    uint32_t wire_action_type{6}; // ACTION_TYPE_SAFE_HOLD
    std::string target_resource;  // CIDR or resource scope

    // 3. Scope
    size_t affected_subgraph_size{0};
    std::vector<std::string> affected_node_ids;
    size_t max_allowed_blast_radius{25};

    // 4. Evidence
    std::vector<std::string> supporting_evidence_ids;
    std::string evidence_digest;

    // 5. State
    std::string state_digest;
    uint64_t evaluation_timestamp_ns{0};

    // 6. Model
    std::string analytical_model_version{"scm-counterfactual-v2.1.0"};
    std::string scm_graph_hash;

    // 7. Uncertainty
    double nominal_availability_loss{0.0};
    double robust_worst_case_outage_prob{0.0};
    double declared_numerical_error{0.0};
    SoundInterval parameter_uncertainty_bounds{0.0, 0.0};

    // 8. Validity
    uint64_t valid_from_ns{0};
    uint64_t valid_until_ns{0};
    uint64_t lease_duration_ms{500};

    // 9. Guarantee
    GuaranteeType guarantee_type{GuaranteeType::ESTIMATE};
    AssuranceClass assurance_class{AssuranceClass::SAMPLED_ESTIMATE};
    bool is_proved{false};
    bool is_executable{false};
    bool safe_set_empty{false};
    bool require_human_override{false};

    // Inaction Trajectory
    InactionTrajectory inaction_trajectory;

    // Computed canonical digests
    std::array<uint8_t, 32> cert_blake3_digest{};
    std::string formatted_digest;           // "blake3:<hex>"
    std::string proposal_compatible_hash;   // Compatible with kargus-auth policy check

    /// Computes the canonical BLAKE3 digest of all 9 bound components.
    void compute_canonical_digest();
};

/**
 * Receiving-Boundary Certificate Verification Result.
 */
struct CertificateVerificationResult {
    CertificateVerificationStatus status{CertificateVerificationStatus::ADMIT};
    std::string reason;
    bool can_mint_autonomous_authority{false};
    bool require_human_override{false};

    [[nodiscard]] bool is_admitted() const noexcept {
        return status == CertificateVerificationStatus::ADMIT;
    }
};

/**
 * Receiving-boundary validator (ADR-0020 / Target PEP Sovereignty / Problem 4 §8.8).
 * Never trusts a hash without independently validating all typed contents.
 */
class ConsequenceCertificateValidator {
public:
    static CertificateVerificationResult verify(
        const TypedConsequenceCertificate& cert,
        const WireProcessAnchor& presented_target,
        uint32_t presented_wire_action,
        size_t presented_scope_count,
        const std::string& presented_resource,
        uint64_t current_time_ns,
        double max_allowed_outage_prob,
        bool is_critical_service
    );
};

} // namespace kargus::assess

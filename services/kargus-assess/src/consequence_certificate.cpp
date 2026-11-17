#include "kargus/assess/consequence_certificate.hpp"
#include <cstring>
#include <cstdio>
#include <algorithm>
#include <cmath>

extern "C" {
#include "blake3.h"
}

namespace kargus::assess {

namespace {

inline void hash_u32(blake3_hasher* hasher, uint32_t val) {
    uint8_t bytes[4] = {
        static_cast<uint8_t>((val >> 24) & 0xFF),
        static_cast<uint8_t>((val >> 16) & 0xFF),
        static_cast<uint8_t>((val >> 8) & 0xFF),
        static_cast<uint8_t>(val & 0xFF)
    };
    blake3_hasher_update(hasher, bytes, 4);
}

inline void hash_u64(blake3_hasher* hasher, uint64_t val) {
    uint8_t bytes[8] = {
        static_cast<uint8_t>((val >> 56) & 0xFF),
        static_cast<uint8_t>((val >> 48) & 0xFF),
        static_cast<uint8_t>((val >> 40) & 0xFF),
        static_cast<uint8_t>((val >> 32) & 0xFF),
        static_cast<uint8_t>((val >> 24) & 0xFF),
        static_cast<uint8_t>((val >> 16) & 0xFF),
        static_cast<uint8_t>((val >> 8) & 0xFF),
        static_cast<uint8_t>(val & 0xFF)
    };
    blake3_hasher_update(hasher, bytes, 8);
}

inline void hash_f64(blake3_hasher* hasher, double val) {
    // Canonicalize IEEE 754 negative zero to positive zero (SEC-ZONE3-FLOAT-001).
    if (val == 0.0) val = 0.0;
    uint64_t bits;
    std::memcpy(&bits, &val, sizeof(bits));
    hash_u64(hasher, bits);
}

inline void hash_str(blake3_hasher* hasher, const std::string& str) {
    hash_u32(hasher, static_cast<uint32_t>(str.size()));
    if (!str.empty()) {
        blake3_hasher_update(hasher, str.data(), str.size());
    }
}

inline void hash_u8(blake3_hasher* hasher, uint8_t byte) {
    blake3_hasher_update(hasher, &byte, 1);
}

inline std::string to_hex_string(const uint8_t* data, size_t len) {
    std::string hex;
    hex.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        std::snprintf(&hex[i * 2], 3, "%02x", data[i]);
    }
    return hex;
}

} // namespace

void TypedConsequenceCertificate::compute_canonical_digest() {
    blake3_hasher hasher;
    blake3_hasher_init_derive_key(&hasher, "K-ARGUS Typed Consequence Certificate v2");

    // Header
    hash_u32(&hasher, certificate_version);
    hash_str(&hasher, certificate_id);

    // 1. Target
    hash_str(&hasher, target_node_id);
    hash_str(&hasher, target_process.host_boot_uuid);
    hash_str(&hasher, target_process.cgroup_uuid);
    hash_u64(&hasher, target_process.pidfd_birth_nsec);
    hash_u32(&hasher, target_process.host_pid);
    hash_u64(&hasher, target_process.mnt_ns_id);

    // 2. Action
    hash_u32(&hasher, static_cast<uint32_t>(internal_action));
    hash_u32(&hasher, wire_action_type);
    hash_str(&hasher, target_resource);

    // 3. Scope
    hash_u64(&hasher, static_cast<uint64_t>(affected_subgraph_size));
    hash_u32(&hasher, static_cast<uint32_t>(affected_node_ids.size()));
    for (const auto& nid : affected_node_ids) {
        hash_str(&hasher, nid);
    }
    hash_u64(&hasher, static_cast<uint64_t>(max_allowed_blast_radius));

    // 4. Evidence
    hash_u32(&hasher, static_cast<uint32_t>(supporting_evidence_ids.size()));
    for (const auto& evid : supporting_evidence_ids) {
        hash_str(&hasher, evid);
    }
    hash_str(&hasher, evidence_digest);

    // 5. State
    hash_str(&hasher, state_digest);
    hash_u64(&hasher, evaluation_timestamp_ns);

    // 6. Model
    hash_str(&hasher, analytical_model_version);
    hash_str(&hasher, scm_graph_hash);

    // 7. Uncertainty
    hash_f64(&hasher, nominal_availability_loss);
    hash_f64(&hasher, robust_worst_case_outage_prob);
    hash_f64(&hasher, declared_numerical_error);
    hash_f64(&hasher, parameter_uncertainty_bounds.lower);
    hash_f64(&hasher, parameter_uncertainty_bounds.upper);

    // 8. Validity
    hash_u64(&hasher, valid_from_ns);
    hash_u64(&hasher, valid_until_ns);
    hash_u64(&hasher, lease_duration_ms);

    // 9. Guarantee
    hash_u8(&hasher, static_cast<uint8_t>(guarantee_type));
    hash_u8(&hasher, static_cast<uint8_t>(assurance_class));
    hash_u8(&hasher, is_proved ? 1 : 0);
    hash_u8(&hasher, is_executable ? 1 : 0);
    hash_u8(&hasher, safe_set_empty ? 1 : 0);
    hash_u8(&hasher, require_human_override ? 1 : 0);

    // Inaction Trajectory
    hash_f64(&hasher, inaction_trajectory.uncontained_threat_severity);
    hash_f64(&hasher, inaction_trajectory.projected_cascade_probability);
    hash_f64(&hasher, inaction_trajectory.projected_availability_loss);
    hash_u64(&hasher, static_cast<uint64_t>(inaction_trajectory.projected_compromised_nodes));
    hash_u8(&hasher, inaction_trajectory.threat_remains_active ? 1 : 0);

    blake3_hasher_finalize(&hasher, cert_blake3_digest.data(), 32);
    formatted_digest = "blake3:" + to_hex_string(cert_blake3_digest.data(), 32);

    // Compute proposal-compatible hash matching kargus-auth v1
    blake3_hasher auth_hasher;
    blake3_hasher_init_derive_key(&auth_hasher, "K-ARGUS SCM Consequence Certificate v1");

    hash_str(&auth_hasher, certificate_id);
    hash_str(&auth_hasher, target_process.host_boot_uuid);
    hash_str(&auth_hasher, target_process.cgroup_uuid);
    hash_u64(&auth_hasher, target_process.pidfd_birth_nsec);
    hash_u32(&auth_hasher, target_process.host_pid);
    hash_u64(&auth_hasher, target_process.mnt_ns_id);

    hash_u32(&auth_hasher, wire_action_type);
    hash_f64(&auth_hasher, nominal_availability_loss);
    hash_f64(&auth_hasher, 1.0 - robust_worst_case_outage_prob); // Security benefit representation

    hash_u32(&auth_hasher, static_cast<uint32_t>(supporting_evidence_ids.size()));
    for (const auto& evid : supporting_evidence_ids) {
        hash_str(&auth_hasher, evid);
    }

    hash_str(&auth_hasher, analytical_model_version);
    hash_str(&auth_hasher, target_resource);
    hash_str(&auth_hasher, ""); // challenge nonce
    hash_u64(&auth_hasher, 1);  // incarnation
    hash_u8(&auth_hasher, require_human_override ? 1 : 0);

    uint8_t auth_raw[32];
    blake3_hasher_finalize(&auth_hasher, auth_raw, 32);
    proposal_compatible_hash = "blake3:" + to_hex_string(auth_raw, 32);
}

CertificateVerificationResult ConsequenceCertificateValidator::verify(
    const TypedConsequenceCertificate& cert,
    const WireProcessAnchor& presented_target,
    uint32_t presented_wire_action,
    size_t presented_scope_count,
    const std::string& presented_resource,
    uint64_t current_time_ns,
    double max_allowed_outage_prob,
    bool is_critical_service
) {
    CertificateVerificationResult res;

    // 1. Version check
    if (cert.certificate_version != 2) {
        res.status = CertificateVerificationStatus::REJECT_VERSION_UNSUPPORTED;
        res.reason = "Unsupported certificate version: " + std::to_string(cert.certificate_version) + " (expected 2)";
        res.can_mint_autonomous_authority = false;
        res.require_human_override = true;
        return res;
    }

    // 2. Digest Authenticity check
    TypedConsequenceCertificate cert_copy = cert;
    cert_copy.compute_canonical_digest();
    if (cert_copy.formatted_digest != cert.formatted_digest ||
        cert_copy.cert_blake3_digest != cert.cert_blake3_digest) {
        res.status = CertificateVerificationStatus::REJECT_DIGEST_MISMATCH;
        res.reason = "Cryptographic certificate digest mismatch: untrusted content altered";
        res.can_mint_autonomous_authority = false;
        res.require_human_override = true;
        return res;
    }

    // 3. Target matching
    if (!(cert.target_process == presented_target)) {
        res.status = CertificateVerificationStatus::REJECT_FIELD_MISMATCH_TARGET;
        res.reason = "Target process anchor mismatch between certificate and presentation";
        res.can_mint_autonomous_authority = false;
        res.require_human_override = true;
        return res;
    }

    // 4. Action matching
    if (cert.wire_action_type != presented_wire_action) {
        res.status = CertificateVerificationStatus::REJECT_FIELD_MISMATCH_ACTION;
        res.reason = "Action mismatch: certificate bound to wire action " +
            std::to_string(cert.wire_action_type) + ", but presented action is " +
            std::to_string(presented_wire_action);
        res.can_mint_autonomous_authority = false;
        res.require_human_override = true;
        return res;
    }

    // 5. Scope matching
    auto& scope_ids = cert_copy.affected_node_ids;
    std::sort(scope_ids.begin(), scope_ids.end());
    if (presented_scope_count != cert.affected_subgraph_size ||
        scope_ids.size() != cert.affected_subgraph_size ||
        (!scope_ids.empty() && scope_ids.front().empty()) ||
        std::adjacent_find(scope_ids.begin(), scope_ids.end()) != scope_ids.end() ||
        cert.affected_subgraph_size > cert.max_allowed_blast_radius ||
        cert.target_resource != presented_resource) {
        res.status = CertificateVerificationStatus::REJECT_FIELD_MISMATCH_SCOPE;
        res.reason = "Scope breach: invalid affected nodes, count, blast radius or resource mismatch";
        res.can_mint_autonomous_authority = false;
        res.require_human_override = true;
        return res;
    }

    // 6. Validity window check
    if (current_time_ns < cert.valid_from_ns || current_time_ns > cert.valid_until_ns) {
        res.status = CertificateVerificationStatus::REJECT_EXPIRED;
        res.reason = "Certificate validity lease expired: current time " + std::to_string(current_time_ns) +
            " not in [" + std::to_string(cert.valid_from_ns) + ", " + std::to_string(cert.valid_until_ns) + "]";
        res.can_mint_autonomous_authority = false;
        res.require_human_override = true;
        return res;
    }

    // 7. Safe set & Executability check
    if (cert.safe_set_empty || !cert.is_executable) {
        res.status = CertificateVerificationStatus::REJECT_EMPTY_SAFE_SET;
        res.reason = "Infeasible safe set: certificate marked non-executable; autonomous minting vetoed";
        res.can_mint_autonomous_authority = false;
        res.require_human_override = true;
        return res;
    }

    // 8. Critical Service Veto
    if (is_critical_service) {
        res.status = CertificateVerificationStatus::REJECT_CRITICAL_SERVICE_VETO;
        res.reason = "Critical service protection: autonomous capability minting strictly forbidden for critical node";
        res.can_mint_autonomous_authority = false;
        res.require_human_override = true;
        return res;
    }

    // 9. Epistemic Guarantee Check
    if (!cert.is_proved ||
        cert.assurance_class == AssuranceClass::SAMPLED_ESTIMATE ||
        cert.assurance_class == AssuranceClass::COMPUTE_UNKNOWN) {
        res.status = CertificateVerificationStatus::REJECT_UNPROVED_GUARANTEE;
        res.reason = "Unproved consequence guarantee: sampled estimate or unknown cannot autonomously mint authority";
        res.can_mint_autonomous_authority = false;
        res.require_human_override = true;
        return res;
    }

    // 10. Robust Chance Constraint (SLO) Check
    const auto probability = [](double value) {
        return std::isfinite(value) && value >= 0.0 && value <= 1.0;
    };
    if (!probability(cert.robust_worst_case_outage_prob) || !probability(max_allowed_outage_prob) ||
        cert.robust_worst_case_outage_prob > max_allowed_outage_prob) {
        res.status = CertificateVerificationStatus::REJECT_SLO_BREACH;
        res.reason = "Invalid robust outage probability or policy limit: " +
            std::to_string(cert.robust_worst_case_outage_prob) + " vs " +
            std::to_string(max_allowed_outage_prob);
        res.can_mint_autonomous_authority = false;
        res.require_human_override = true;
        return res;
    }

    // 11. Human override flag check
    if (cert.require_human_override) {
        res.status = CertificateVerificationStatus::REJECT_HUMAN_OVERRIDE_REQUIRED;
        res.reason = "Certificate requires explicit human override";
        res.can_mint_autonomous_authority = false;
        res.require_human_override = true;
        return res;
    }

    // All gates cleared
    res.status = CertificateVerificationStatus::ADMIT;
    res.reason = "Consequence certificate independently verified and admitted";
    res.can_mint_autonomous_authority = true;
    res.require_human_override = false;
    return res;
}

} // namespace kargus::assess

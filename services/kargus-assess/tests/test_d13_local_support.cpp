#include "kargus/assess/local_support.hpp"

#include <array>
#include <iostream>
#include <stdexcept>

using namespace kargus::assess;

namespace {
void require(bool condition, const char* failure) {
    if (!condition) throw std::runtime_error(failure);
}

LocalSupportItem item(std::string id, uint8_t digest_byte, uint64_t when) {
    LocalSupportItem result;
    auto& evidence = result.observation;
    evidence.evidence_id = std::move(id);
    evidence.target_entity_id = "exact-target";
    evidence.occurred_at_ns = when;
    evidence.host_identity = "kernel";
    evidence.source_sensor_id = "observer";
    evidence.signing_key_id = "key";
    evidence.upstream_input_id = "ring";
    evidence.administrative_domain_id = "owner";
    result.signed_body_digest[0] = digest_byte;
    return result;
}
}

int main() {
    try {
        LocalSupportScope scope{"exact-target", "observed-behavior/v1", 100, 200, {7}};
        const std::array basis{item("marker", 1, 120), item("connect", 2, 150)};
        const auto result = evaluate_local_support(scope, basis);
        require(result.status == "SHARED_ORIGIN" && result.assurance == EpistemicState::DEPENDENT,
                "shared provenance requires dependent assurance");
        require(result.n_eff_low == 1 && result.failure_diversity == 1 &&
                result.uncertainty == 0.5 && result.conflict_mass == 0,
                "two same-origin items cannot increase independent support");
        const std::array reversed{basis[1], basis[0]};
        require(evaluate_local_support(scope, reversed).basis_digest == result.basis_digest,
                "the same set must bind to one canonical digest");
        auto changed_scope = scope;
        changed_scope.hypothesis = "different-hypothesis/v1";
        require(evaluate_local_support(changed_scope, basis).basis_digest != result.basis_digest,
                "hypothesis was not bound");
        changed_scope = scope;
        changed_scope.graph_digest[0] ^= 1;
        require(evaluate_local_support(changed_scope, basis).basis_digest != result.basis_digest,
                "graph cut was not bound");
        changed_scope = scope;
        ++changed_scope.window_end_ns;
        require(evaluate_local_support(changed_scope, basis).basis_digest != result.basis_digest,
                "window was not bound");
        changed_scope.window_start_ns = 130;
        require(evaluate_local_support(changed_scope, basis).status == "OUTSIDE_SCOPE",
                "out-of-window evidence accepted");
        changed_scope = scope;
        changed_scope.target = "another-incarnation";
        require(evaluate_local_support(changed_scope, basis).status == "OUTSIDE_SCOPE",
                "different target accepted");
        auto changed = basis;
        changed[0].signed_body_digest[1] = 42;
        require(evaluate_local_support(scope, changed).basis_digest != result.basis_digest,
                "original signed body was not bound");
        changed = basis;
        changed[1].signed_body_digest = changed[0].signed_body_digest;
        require(evaluate_local_support(scope, changed).status == "DUPLICATE_EVIDENCE",
                "relabeled original body added support");
        changed = basis;
        changed[1].observation.evidence_id = changed[0].observation.evidence_id;
        require(evaluate_local_support(scope, changed).status == "DUPLICATE_EVIDENCE",
                "duplicate evidence identity added support");
        changed = basis;
        changed[1].observation.is_malicious_claim = false;
        const auto conflict = evaluate_local_support(scope, changed);
        require(conflict.status == "CONTESTED" && conflict.conflict_mass == 1 &&
                conflict.n_eff_low == 1, "contradiction did not survive fusion");
        changed = basis;
        changed[1].observation.signing_key_id.clear();
        const auto unknown = evaluate_local_support(scope, changed);
        require(unknown.status == "UNKNOWN_PROVENANCE" &&
                unknown.assurance == EpistemicState::UNKNOWN && unknown.n_eff_low == 0 &&
                unknown.uncertainty == 1, "unknown signer provided support");
        changed = basis;
        changed[1].observation.host_identity = "peer";
        require(evaluate_local_support(scope, changed).status == "OUTSIDE_LOCAL_ORIGIN",
                "unqualified foreign origin joined local basis");
        const std::vector<LocalSupportItem> overflow(101, basis[0]);
        require(evaluate_local_support(scope, overflow).status == "BUDGET_EXCEEDED",
                "over-budget basis entered evaluation");
        std::cout << "PASS scoped local basis, dependency, conflict and refusal checks\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

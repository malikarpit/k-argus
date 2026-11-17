#include "kargus/assess/local_support.hpp"
#include "blake3.h"

#include <bit>
#include <string_view>
#include <unordered_set>

namespace kargus::assess {
namespace {
constexpr size_t kMaxBasisItems = 100;
constexpr size_t kMaxFieldBytes = 512;
constexpr uint64_t kMaxWindowNs = 5'000'000'000ULL;

bool bounded(std::string_view value) {
    return !value.empty() && value.size() <= kMaxFieldBytes;
}

bool has_digest(const std::array<uint8_t, 32>& digest) {
    return std::any_of(digest.begin(), digest.end(), [](uint8_t value) { return value != 0; });
}

void hash_u64(blake3_hasher& hash, uint64_t value) {
    std::array<uint8_t, 8> bytes{};
    for (size_t i = 0; i < bytes.size(); ++i) {
        bytes[i] = static_cast<uint8_t>(value >> (8 * i));
    }
    blake3_hasher_update(&hash, bytes.data(), bytes.size());
}

void hash_string(blake3_hasher& hash, std::string_view value) {
    hash_u64(hash, value.size());
    blake3_hasher_update(&hash, value.data(), value.size());
}

std::string finish(blake3_hasher& hash) {
    static constexpr char hex[] = "0123456789abcdef";
    std::array<uint8_t, 32> digest{};
    blake3_hasher_finalize(&hash, digest.data(), digest.size());
    std::string result;
    result.reserve(64);
    for (const auto byte : digest) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 15]);
    }
    return result;
}
} // namespace

LocalSupportResult evaluate_local_support(
    const LocalSupportScope& scope, std::span<const LocalSupportItem> basis) {
    LocalSupportResult result;
    result.status = "INVALID_SCOPE";
    if (!bounded(scope.target) || !bounded(scope.hypothesis) || !has_digest(scope.graph_digest) ||
        scope.window_start_ns == 0 || scope.window_end_ns < scope.window_start_ns ||
        scope.window_end_ns - scope.window_start_ns > kMaxWindowNs) {
        return result;
    }
    result.status = "EMPTY_BASIS";
    if (basis.empty()) return result;
    result.status = "BUDGET_EXCEEDED";
    if (basis.size() > kMaxBasisItems) return result;

    const auto& origin = basis.front().observation;
    std::vector<const LocalSupportItem*> ordered;
    ordered.reserve(basis.size());
    std::unordered_set<std::string_view> ids;
    std::vector<std::array<uint8_t, 32>> digests;
    digests.reserve(basis.size());
    for (const auto& item : basis) {
        const auto& evidence = item.observation;
        if (evidence.target_entity_id != scope.target || evidence.occurred_at_ns < scope.window_start_ns ||
            evidence.occurred_at_ns > scope.window_end_ns) {
            result.status = "OUTSIDE_SCOPE";
            return result;
        }
        if (!bounded(evidence.evidence_id) || !bounded(evidence.host_identity) ||
            !bounded(evidence.source_sensor_id) || !bounded(evidence.signing_key_id) ||
            !bounded(evidence.upstream_input_id) || !bounded(evidence.administrative_domain_id) ||
            evidence.causal_root_id.size() > kMaxFieldBytes || !has_digest(item.signed_body_digest) ||
            !std::isfinite(evidence.confidence) || evidence.confidence < 0 || evidence.confidence > 1 ||
            !std::isfinite(evidence.trust_rating) || evidence.trust_rating <= 0 || evidence.trust_rating > 1) {
            result.status = "UNKNOWN_PROVENANCE";
            return result;
        }
        if (evidence.host_identity != origin.host_identity ||
            evidence.source_sensor_id != origin.source_sensor_id ||
            evidence.signing_key_id != origin.signing_key_id ||
            evidence.upstream_input_id != origin.upstream_input_id ||
            evidence.administrative_domain_id != origin.administrative_domain_id) {
            result.status = "OUTSIDE_LOCAL_ORIGIN";
            return result;
        }
        if (!ids.emplace(evidence.evidence_id).second ||
            std::find(digests.begin(), digests.end(), item.signed_body_digest) != digests.end()) {
            result.status = "DUPLICATE_EVIDENCE";
            return result;
        }
        digests.push_back(item.signed_body_digest);
        ordered.push_back(&item);
    }
    std::sort(ordered.begin(), ordered.end(), [](const auto* a, const auto* b) {
        return a->observation.evidence_id < b->observation.evidence_id;
    });

    blake3_hasher hash;
    blake3_hasher_init(&hash);
    hash_string(hash, "kargus.local-support-basis.v1");
    hash_string(hash, scope.target);
    hash_string(hash, scope.hypothesis);
    hash_u64(hash, scope.window_start_ns);
    hash_u64(hash, scope.window_end_ns);
    blake3_hasher_update(&hash, scope.graph_digest.data(), scope.graph_digest.size());
    hash_u64(hash, ordered.size());
    std::vector<EvidenceItemView> evidence_set;
    evidence_set.reserve(ordered.size());
    for (const auto* item : ordered) {
        const auto& evidence = item->observation;
        for (const auto* field : {&evidence.evidence_id, &evidence.causal_root_id,
                                 &evidence.source_sensor_id, &evidence.upstream_input_id,
                                 &evidence.host_identity, &evidence.administrative_domain_id,
                                 &evidence.signing_key_id}) {
            hash_string(hash, *field);
        }
        hash_u64(hash, evidence.occurred_at_ns);
        hash_u64(hash, std::bit_cast<uint64_t>(evidence.confidence));
        hash_u64(hash, std::bit_cast<uint64_t>(evidence.trust_rating));
        hash_u64(hash, evidence.is_malicious_claim);
        blake3_hasher_update(&hash, item->signed_body_digest.data(), item->signed_body_digest.size());
        evidence_set.push_back(evidence);
    }
    const CandidateIndependenceModel model;
    const auto& parameters = model.weights();
    hash_string(hash, "T1-local-support-v1");
    for (double coefficient : {parameters.w_lineage, parameters.w_sensor,
                               parameters.w_input, parameters.w_temporal}) {
        hash_u64(hash, std::bit_cast<uint64_t>(coefficient));
    }
    hash_u64(hash, kMaxWindowNs);
    result.basis_digest = finish(hash);

    std::vector<double> redundancy;
    std::vector<double> failure;
    model.compute_redundancy_matrices(evidence_set, redundancy, failure, kMaxWindowNs);
    result.n_eff_info = model.compute_continuous_n_eff(evidence_set, redundancy);
    // One verified common origin supplies one failure domain. Treat its
    // unresolved independent contribution as completely correlated for R+.
    const std::vector<double> conservative(basis.size() * basis.size(), 1.0);
    result.n_eff_low = model.compute_continuous_n_eff(evidence_set, conservative);
    if (result.n_eff_low == 0.0) {
        result.status = "NO_POSITIVE_WEIGHT";
        return result;
    }
    // Failure diversity counts proven failure domains. This API required a
    // single common kernel before applying the informational bound above.
    result.failure_diversity = 1;
    result.assurance = EpistemicState::DEPENDENT;
    std::vector<SubjectiveOpinion> opinions;
    opinions.reserve(evidence_set.size());
    for (const auto& evidence : evidence_set) opinions.push_back(model.to_opinion(evidence));
    const auto fused = model.fuse_abf(opinions);
    const double mass = fused.belief + fused.disbelief;
    if (mass > 1e-9) result.conflict_mass = 2 * std::min(fused.belief, fused.disbelief) / mass;
    result.uncertainty = fused.uncertainty;
    result.status = result.conflict_mass >= 0.5 ? "CONTESTED" : "SHARED_ORIGIN";
    return result;
}

} // namespace kargus::assess

#pragma once

#include "kargus/assess/independence.hpp"

#include <array>
#include <span>

namespace kargus::assess {

struct LocalSupportScope {
    std::string target;
    std::string hypothesis;
    uint64_t window_start_ns{};
    uint64_t window_end_ns{};
    std::array<uint8_t, 32> graph_digest{};
};

struct LocalSupportItem {
    // is_malicious_claim carries polarity relative to the requested hypothesis
    // in the common opinion evaluator. It does not classify a kernel event.
    EvidenceItemView observation;
    std::array<uint8_t, 32> signed_body_digest{};
};

struct LocalSupportResult {
    std::string status;
    std::string basis_digest;
    EpistemicState assurance{EpistemicState::UNKNOWN};
    double n_eff_info{};
    double n_eff_low{};
    double failure_diversity{};
    double conflict_mass{};
    double uncertainty{1.0};
};

// A bounded retained local basis from one verified observer, kernel and
// signer. Callers must authenticate original evidence and verify that the
// exact target and hypothesis are supported by the selected observations.
// The result carries no capability or consequence certificate.
[[nodiscard]] LocalSupportResult evaluate_local_support(
    const LocalSupportScope& scope, std::span<const LocalSupportItem> basis);

} // namespace kargus::assess

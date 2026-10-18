#pragma once

#include "scm_engine.hpp"
#include <optional>
#include <string_view>

namespace kargus::assess {

// These are wire meanings, not containment tiers or permissions to execute.
// The schema compatibility test checks them against both proposal.proto trees.
struct ProposalActionMapping {
    uint32_t wire_value;
    std::string_view certificate_name;
};

inline constexpr ProposalActionMapping kWireSafeHold{6, "SAFE_HOLD"};
inline constexpr ProposalActionMapping kWireCgroupFreeze{1, "CGROUP_FREEZE"};
inline constexpr ProposalActionMapping kWireNetworkIsolate{3, "NETWORK_ISOLATE"};
inline constexpr ProposalActionMapping kWireProcessTerminate{4, "PROCESS_TERMINATE"};

[[nodiscard]] constexpr std::optional<ProposalActionMapping> to_wire_action(
    ContainmentActionType action) noexcept {
    switch (action) {
        case ContainmentActionType::SAFE_HOLD: return kWireSafeHold;
        case ContainmentActionType::CGROUP_FREEZE: return kWireCgroupFreeze;
        case ContainmentActionType::NETWORK_ISOLATE: return kWireNetworkIsolate;
        case ContainmentActionType::KILL_PROCESS: return kWireProcessTerminate;
        // There is no RATE_LIMIT wire operation. Wire 2 means BPF_LSM_BLOCK.
        case ContainmentActionType::RATE_LIMIT: return std::nullopt;
    }
    return std::nullopt; // Invalid/new internal values never acquire a wire meaning.
}

struct ProposalActionResolution {
    ProposalActionMapping mapping;
    bool rejected;
};

[[nodiscard]] constexpr ProposalActionResolution resolve_proposal_action(
    std::optional<ContainmentActionType> selected) noexcept {
    if (selected.has_value()) {
        if (auto mapping = to_wire_action(*selected)) {
            return {*mapping, false};
        }
    }
    // Absence/unsupported selection cannot create a disruptive freeze fallback.
    return {kWireSafeHold, true};
}

} // namespace kargus::assess

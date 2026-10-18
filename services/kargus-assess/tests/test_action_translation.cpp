#include "kargus/assess/action_translation.hpp"
#include <cassert>
#include <iostream>
#include <limits>

using namespace kargus::assess;

int main() {
    // Golden semantic cases checked independently against proposal.proto below.
    struct Case { ContainmentActionType internal; uint32_t wire; const char* name; };
    constexpr Case cases[] = {
        {ContainmentActionType::SAFE_HOLD, 6, "SAFE_HOLD"},
        {ContainmentActionType::CGROUP_FREEZE, 1, "CGROUP_FREEZE"},
        {ContainmentActionType::NETWORK_ISOLATE, 3, "NETWORK_ISOLATE"},
        {ContainmentActionType::KILL_PROCESS, 4, "PROCESS_TERMINATE"},
    };
    for (const auto& item : cases) {
        const auto mapping = to_wire_action(item.internal);
        assert(mapping.has_value());
        assert(mapping->wire_value == item.wire);
        assert(mapping->certificate_name == item.name);
        const auto resolved = resolve_proposal_action(item.internal);
        assert(!resolved.rejected);
        assert(resolved.mapping.wire_value == item.wire);
        std::cout << "ACTION_TYPE_" << mapping->certificate_name << '=' << mapping->wire_value << '\n';
    }
    assert(!to_wire_action(ContainmentActionType::RATE_LIMIT).has_value());
    for (uint32_t invalid : {4U, 6U, 7U, 9U, std::numeric_limits<uint32_t>::max()}) {
        const auto action = static_cast<ContainmentActionType>(invalid);
        assert(!to_wire_action(action).has_value());
        const auto resolved = resolve_proposal_action(action);
        assert(resolved.rejected && resolved.mapping.wire_value == 6);
    }
    const auto unsupported = resolve_proposal_action(ContainmentActionType::RATE_LIMIT);
    assert(unsupported.rejected && unsupported.mapping.wire_value == 6);
    const auto absent = resolve_proposal_action(std::nullopt);
    assert(absent.rejected && absent.mapping.wire_value == 6);
}

// Use the daemon's normal protobuf serializer without duplicating its wire contract.
#define main kargus_assess_daemon_entry_for_probe
#include "../src/main.cpp"
#undef main

#include <sstream>

int main(int argc, char** argv) {
    if (argc != 13) return 2;
    std::vector<std::string> parts;
    std::istringstream input(argv[1]);
    std::string part;
    while (std::getline(input, part, ':')) parts.push_back(part);
    if (parts.size() != 7 || parts[0] != "proc" || parts[1] != "v1") return 2;
    const auto number = [](const std::string& value, uint64_t& out) {
        const auto parsed = std::from_chars(value.data(), value.data() + value.size(), out);
        return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size() && out > 0;
    };
    ProcessAnchorInfo anchor;
    anchor.host_boot_uuid = parts[2];
    anchor.cgroup_uuid = parts[3];
    uint64_t pid{}, action{};
    if (!number(parts[4], anchor.birth_time_ns) || !number(parts[5], pid) || pid > UINT32_MAX ||
        !number(parts[6], anchor.mnt_ns_id)) return 2;
    anchor.host_pid = static_cast<uint32_t>(pid);
    kargus::assess::RetainedConsequenceBinding binding;
    binding.target_anchor = argv[1];
    binding.certificate_blake3 = argv[2];
    binding.model_blake3 = argv[3];
    binding.graph_blake3 = argv[4];
    binding.basis_blake3 = argv[5];
    binding.scope_blake3 = argv[6];
    if (!number(argv[7], binding.cut_boottime_ns) || !number(argv[8], binding.valid_from_monotonic_ns) ||
        !number(argv[9], binding.valid_until_monotonic_ns) || !number(argv[10], action) || action > 9) return 2;
    binding.assessed_action_type = static_cast<uint32_t>(action);
    kargus::assess::ActionProposalObject proposal;
    proposal.proposal_id = "d16-retained-" + binding.certificate_blake3;
    proposal.target_entity_id = binding.target_anchor;
    proposal.action_type = 6;
    proposal.proposal_time_ns = binding.cut_boottime_ns;
    std::istringstream evidence(argv[11]);
    while (std::getline(evidence, part, ',')) {
        if (part.empty() || proposal.supporting_evidence_ids.size() == 16) return 2;
        proposal.supporting_evidence_ids.push_back(part);
    }
    if (proposal.supporting_evidence_ids.empty()) return 2;
    proposal.retained_consequence = binding;
    const auto bytes = serialize_proposal_proto(proposal, anchor);
    if (bytes.empty()) return 2;
    std::ofstream output(argv[12], std::ios::binary | std::ios::trunc);
    output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    output.close();
    return output ? 0 : 2;
}

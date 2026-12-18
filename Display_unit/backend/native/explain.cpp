// ENG-05-B04: read-only adapter to the existing evaluator, using a declared model.
#include "kargus/assess/counterfactual_evaluator.hpp"
#include <charconv>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <string>

static std::string json_string(const std::string& value) {
    std::ostringstream out;
    out << '"';
    for (unsigned char c : value) {
        if (c == '"' || c == '\\') out << '\\' << c;
        else if (c < 0x20) out << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<unsigned>(c);
        else out << c;
    }
    out << '"';
    return out.str();
}

static const char* action_name(kargus::assess::ContainmentActionType a) {
    using A = kargus::assess::ContainmentActionType;
    switch (a) {
        case A::SAFE_HOLD: return "Hold";
        case A::RATE_LIMIT: return "Throttle";
        case A::CGROUP_FREEZE: return "Freeze";
        case A::NETWORK_ISOLATE: return "Isolate";
        case A::KILL_PROCESS: return "Terminate";
    }
    return "Unknown";
}

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    unsigned pid{};
    const std::string text(argv[1]);
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), pid);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || pid == 0) return 2;
    const std::string critical(argv[2]);
    if (critical != "0" && critical != "1") return 2;
    using namespace kargus::assess;
    CausalDagEngine graph;
    if (!graph.add_node(DagNode("target", "demo worker", StateRisk::Suspicious, 1, 0, pid, 0, "scenario workload", critical == "1")) ||
        !graph.add_node(DagNode("api", "declared API dependency")) || !graph.add_edge("target", "api")) return 3;
    CounterfactualEvaluator evaluator;
    const auto result = evaluator.evaluate_candidate_actions(graph, "target", 0.95, 5'000'000'000ULL);
    std::cout << "{\"model\":\"demo-service-dependencies-v1\",\"kind\":\"BRIDGED\",\"assurance\":\"Model prediction; fixed heuristic scores, not calibrated probabilities\",\"threat_confidence_assumption\":0.95,\"actions\":[";
    bool first = true;
    for (const auto& a : result.all_evaluated_actions) {
        if (!first) std::cout << ',';
        first = false;
        std::cout << "{\"action\":\"" << action_name(a.action) << "\",\"security_benefit\":" << a.security_benefit
                  << ",\"availability_impact\":" << a.availability_impact << ",\"reversibility\":" << a.reversibility
                  << ",\"gate1\":" << (a.passed_gate1 ? "true" : "false") << ",\"gate2\":" << (a.passed_gate2 ? "true" : "false")
                  << ",\"gate1_reason\":" << json_string(a.gate1_rejection_reason) << ",\"gate2_reason\":" << json_string(a.gate2_rejection_reason)
                  << ",\"worst_case_outage_estimate\":" << a.robust_worst_case_outage_prob
                  << ",\"proved\":" << (a.is_proved ? "true" : "false") << ",\"pareto\":" << (a.is_pareto_optimal ? "true" : "false") << '}';
    }
    std::cout << "],\"rationale\":" << json_string(result.decision_rationale) << ",\"declared_dependency\":\"worker -> API; availability propagation is a model assumption\",\"human_required\":" << (result.require_human_override ? "true" : "false") << "}\n";
}

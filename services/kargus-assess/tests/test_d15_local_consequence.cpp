#define KARGUS_D15_LOCAL_CONSEQUENCE_NO_MAIN
#include "../tools/d15_local_consequence.cpp"
#include <stdexcept>
#include <tuple>

namespace {
using namespace d15_local_consequence;

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

Expected populate(CausalDagEngine& graph) {
    Expected expected{1000, "", "", "/tmp/d15-marker", "endpoint:net:127.0.0.1:8000"};
    DagNode parent;
    parent.host_boot_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    parent.cgroup_uuid = "7001";
    parent.birth_boottime_ns = 100;
    parent.exit_time_ns = 900;
    parent.host_pid = 40;
    parent.mnt_ns_id = 7;
    parent.id = canonical_process_id(parent);
    auto child = parent;
    child.birth_boottime_ns = 200;
    child.host_pid = 41;
    child.id = canonical_process_id(child);
    expected.parent_process_id = parent.id;
    expected.child_process_id = child.id;
    require(graph.add_node(parent) && graph.add_node(child), "process nodes");
    require(graph.add_node(DagNode(expected.socket_endpoint, "ACK endpoint")), "endpoint");
    require(graph.add_edge(child.id, expected.socket_endpoint, 1, EdgeType::SocketObservation), "observation");
    return expected;
}

std::string input(const Expected& expected) {
    return "KARGUS_D15_CONSEQUENCE 1\nmodel d15-standalone-constant-queue-v1\n"
        "equation reflected-constant-fluid-queue/v1\nprovenance configured-analytical\ntarget " +
        expected.child_process_id + "\nbasis-blake3 " + std::string(64, 'a') +
        "\ngraph-blake3 " + std::string(64, 'b') +
        "\nhypothesis controlled-child-observed-marker-open-and-ack-sink-connect/v1\n"
        "window-start-ns 100\nacquired-monotonic-ns 1000\nevaluated-monotonic-ns 1000\n"
        "configuration-clock host-monotonic\nfreshness-window-ns 5000000000\nhorizon-ms 500\narrival-rps 4\nservice-rps 8\n"
        "initial-requests 0\ncapacity-requests 2\nretry-probability 0\nmax-retry-attempts 0\n"
        "arrival-uncertainty-rps 0\nservice-uncertainty-rps 0\nmaximum-lost-requests 0\n"
        "max-affected-processes 2\nmax-work 12\ndependency child-worker:sink-service:SERIAL_CHAIN\n"
        "protected-role sink-service\ncircuit-breaker disabled\n"
        "offered-arrivals exogenous-continue-during-interruption\nscope witnessed-parent-child-cgroup\n";
}

bool parse(const std::string& source, Model& model, std::string& reason) {
    return parse_model(std::span(reinterpret_cast<const uint8_t*>(source.data()), source.size()), model, reason);
}

std::string replace(std::string source, const std::string& from, const std::string& to) {
    const auto index = source.find(from);
    require(index != std::string::npos, "negative fixture token");
    source.replace(index, from.size(), to);
    return source;
}
} // namespace

int main() {
    try {
        CausalDagEngine graph;
        const auto expected = populate(graph);
        const auto fixture = input(expected);
        Model model;
        std::string reason, result;
        require(parse(fixture, model, reason), "valid model parse");
        require(evaluate(graph, expected, model, digest(fixture), result, reason), "model evaluation");
        require(result.find("\"historical_authority\":false") != std::string::npos, "historical authority");
        require(result.find("VETO_DESTRUCTIVE") != std::string::npos, "termination veto");
        require(result.find("\"certificate_blake3\":") != std::string::npos, "certificate commitment");
        for (const auto& [from, to] : std::vector<std::pair<std::string, std::string>>{
            {"service-rps 8", "service-rps nan"}, {"service-rps 8", "service-rps -1"},
            {"capacity-requests 2", "capacity-requests 0"}, {"initial-requests 0", "initial-requests 3"},
            {"horizon-ms 500", "horizon-ms 0"}, {"retry-probability 0", "retry-probability 0.2"},
            {"arrival-uncertainty-rps 0", "arrival-uncertainty-rps 1"},
            {"dependency child-worker:sink-service:SERIAL_CHAIN", "dependency sink-service:child-worker:SERIAL_CHAIN"},
            {"model d15-standalone-constant-queue-v1", "model unknown"},
            {"basis-blake3 " + std::string(64, 'a'), "basis-blake3 missing"}}) {
            require(!parse(replace(fixture, from, to), model, reason), "unsupported input accepted");
        }
        require(!parse(fixture + "extra 1\n", model, reason), "unknown field accepted");
        require(!parse(fixture + "arrival-rps 1\n", model, reason), "duplicate field accepted");
        require(!parse(replace(fixture, "service-rps 8\n", ""), model, reason), "missing field defaulted");
        require(!parse(std::string(4097, 'a'), model, reason), "size budget ignored");
        for (const auto& [from, to, refusal] : std::vector<std::tuple<std::string, std::string, std::string>>{
            {"max-work 12", "max-work 11", "COMPUTE_BUDGET"},
            {"acquired-monotonic-ns 1000", "acquired-monotonic-ns 1001", "TARGET_OR_FRESHNESS"},
            {"evaluated-monotonic-ns 1000", "evaluated-monotonic-ns 5000001001", "TARGET_OR_FRESHNESS"},
            {expected.child_process_id, expected.parent_process_id, "TARGET_OR_FRESHNESS"}}) {
            CausalDagEngine negative;
            populate(negative);
            require(parse(replace(fixture, from, to), model, reason), "negative parser");
            require(!evaluate(negative, expected, model, digest(fixture), result, reason) && reason == refusal,
                    "negative binding accepted");
        }
        for (const auto& [from, to, verdict] : std::vector<std::tuple<std::string, std::string, std::string>>{
            {"protected-role sink-service", "protected-role parent", "VETO_PROTECTED"},
            {"max-affected-processes 2", "max-affected-processes 1", "VETO_SCOPE"},
            {"arrival-rps 4", "arrival-rps 8", "VETO_LOSS"}}) {
            CausalDagEngine restricted;
            populate(restricted);
            require(parse(replace(fixture, from, to), model, reason), "policy parser");
            require(evaluate(restricted, expected, model, digest(fixture), result, reason), "policy evaluation");
            if (result.find(verdict) == std::string::npos)
                throw std::runtime_error("hard veto absent: " + verdict + " in " + result);
        }
        CausalDagEngine unresolved;
        populate(unresolved);
        auto prior_namespace = *unresolved.get_node(expected.parent_process_id);
        prior_namespace.mnt_ns_id = 8;
        prior_namespace.id = canonical_process_id(prior_namespace);
        prior_namespace.exit_time_ns = 0;
        require(unresolved.add_node(prior_namespace), "prior namespace anchor");
        require(parse(fixture, model, reason), "scope model parser");
        require(evaluate(unresolved, expected, model, digest(fixture), result, reason), "historical scope");
        require(result.find("UNKNOWN_MEMBERSHIP") != std::string::npos &&
                result.find("\"affected_process_count\":3") != std::string::npos,
                "unresolved cgroup anchor silently collapsed");
        std::cout << "PASS declared retrospective model; target, provenance, bounds, unsupported and policy cases\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

#define KARGUS_D12_DECLARED_TOPOLOGY_PROBE_NO_MAIN
#include "d12_declared_topology_probe.cpp"
#include "kargus/assess/fluid_queue.hpp"
#include "kargus/assess/scm_engine.hpp"
#include "blake3.h"

#include <iomanip>
#include <map>

namespace d15_local_consequence {
using namespace kargus::assess;
using d12_graph_snapshot_probe::Expected;
using d12_graph_snapshot_probe::canonical_process_id;

constexpr std::string_view kModel = "d15-standalone-constant-queue-v1";
constexpr std::string_view kEquation = "reflected-constant-fluid-queue/v1";
constexpr std::string_view kHypothesis = "controlled-child-observed-marker-open-and-ack-sink-connect/v1";

struct Model {
    std::map<std::string, std::string> fields;
    TypedServiceNode worker;
    uint64_t acquired{}, evaluated{}, freshness{}, window_start{}, max_work{}, max_affected{};
    double horizon_ms{}, maximum_lost{};
    std::string basis, graph, target, protected_role;
};

std::string digest(std::span<const uint8_t> bytes) {
    blake3_hasher hash;
    blake3_hasher_init(&hash);
    blake3_hasher_update(&hash, bytes.data(), bytes.size());
    std::array<uint8_t, 32> result{};
    blake3_hasher_finalize(&hash, result.data(), result.size());
    static constexpr char digits[] = "0123456789abcdef";
    std::string text;
    for (const auto byte : result) {
        text.push_back(digits[byte >> 4]);
        text.push_back(digits[byte & 15]);
    }
    return text;
}

std::string digest(const std::string& text) {
    return digest(std::span(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
}

bool hexadecimal(const std::string& text) {
    return text.size() == 64 && std::all_of(text.begin(), text.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}

bool parse_model(std::span<const uint8_t> bytes, Model& model, std::string& reason) {
    const auto fail = [&](const char* value) { reason = value; return false; };
    if (bytes.empty() || bytes.size() > 4096) return fail("MODEL_SIZE");
    for (const auto c : bytes)
        if (c != '\n' && (c < 0x20 || c > 0x7e)) return fail("MODEL_ENCODING");
    const std::array<std::string, 30> keys{
        "KARGUS_D15_CONSEQUENCE", "model", "equation", "provenance", "target", "basis-blake3",
        "graph-blake3", "hypothesis", "window-start-ns", "acquired-monotonic-ns", "evaluated-monotonic-ns",
        "freshness-window-ns", "horizon-ms", "arrival-rps", "service-rps", "initial-requests",
        "capacity-requests", "retry-probability", "max-retry-attempts", "arrival-uncertainty-rps",
        "service-uncertainty-rps", "maximum-lost-requests", "max-affected-processes", "max-work",
        "dependency", "protected-role", "circuit-breaker", "offered-arrivals", "scope", "configuration-clock"};
    Model staged;
    std::istringstream input(std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    std::string line;
    while (std::getline(input, line)) {
        std::istringstream row(line);
        std::string key, value, extra;
        if (!(row >> key >> value) || row >> extra || line.size() > 512 ||
            std::find(keys.begin(), keys.end(), key) == keys.end() ||
            !staged.fields.emplace(key, value).second) return fail("MODEL_FIELDS");
    }
    if (staged.fields.size() != keys.size()) return fail("MISSING_INPUT");
    const auto& f = staged.fields;
    if (f.at("KARGUS_D15_CONSEQUENCE") != "1" || f.at("model") != kModel ||
        f.at("equation") != kEquation || f.at("provenance") != "configured-analytical" ||
        f.at("hypothesis") != kHypothesis || f.at("scope") != "witnessed-parent-child-cgroup" ||
        f.at("configuration-clock") != "host-monotonic" ||
        f.at("offered-arrivals") != "exogenous-continue-during-interruption" ||
        f.at("circuit-breaker") != "disabled") return fail("UNSUPPORTED_MODEL");
    if (f.at("dependency") != "child-worker:sink-service:SERIAL_CHAIN")
        return fail("UNSUPPORTED_OR_CYCLIC_DEPENDENCY");
    const auto number = [&](const char* key, double& out) {
        const auto& value = f.at(key);
        const auto parsed = std::from_chars(value.data(), value.data() + value.size(), out);
        return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size() && std::isfinite(out);
    };
    const auto integer = [&](const char* key, uint64_t& out) {
        return d12_declared_topology_probe::parse_u64(f.at(key), out);
    };
    double arrival{}, service{}, initial{}, capacity{}, retry{}, arrival_error{}, service_error{};
    uint64_t attempts{};
    if (!number("arrival-rps", arrival) || !number("service-rps", service) ||
        !number("initial-requests", initial) || !number("capacity-requests", capacity) ||
        !number("retry-probability", retry) || !number("horizon-ms", staged.horizon_ms) ||
        !number("arrival-uncertainty-rps", arrival_error) || !number("service-uncertainty-rps", service_error) ||
        !number("maximum-lost-requests", staged.maximum_lost) ||
        !integer("max-retry-attempts", attempts) || !integer("max-work", staged.max_work) ||
        !integer("max-affected-processes", staged.max_affected) || !integer("window-start-ns", staged.window_start) ||
        !integer("acquired-monotonic-ns", staged.acquired) || !integer("evaluated-monotonic-ns", staged.evaluated) ||
        !integer("freshness-window-ns", staged.freshness)) return fail("INVALID_UNITS_OR_NUMBERS");
    if (arrival < 0 || arrival > 10000 || service <= 0 || service > 10000 ||
        capacity <= 0 || capacity > 10000 || initial < 0 || initial > capacity ||
        staged.horizon_ms <= 0 || staged.horizon_ms > 5000 || staged.maximum_lost < 0 ||
        staged.maximum_lost > 10000 || staged.max_affected > 16 || staged.max_work > 1024 ||
        staged.freshness == 0 || staged.freshness > 5'000'000'000ULL) return fail("MODEL_BOUNDS");
    if (retry != 0 || attempts != 0 || arrival_error != 0 || service_error != 0)
        return fail("UNSUPPORTED_RETRY_OR_UNCERTAINTY");
    staged.basis = f.at("basis-blake3");
    staged.graph = f.at("graph-blake3");
    staged.target = f.at("target");
    staged.protected_role = f.at("protected-role");
    if (!hexadecimal(staged.basis) || !hexadecimal(staged.graph) ||
        (staged.protected_role != "sink-service" && staged.protected_role != "parent" &&
         staged.protected_role != "child-worker")) return fail("INVALID_BINDING");
    const auto declared = [&](double value) {
        return ProvenanceValue<double>{value, ProvenanceSource::CONFIGURED, staged.acquired, staged.freshness};
    };
    staged.worker.id = staged.target;
    staged.worker.aggregate_capacity_rps = declared(service);
    staged.worker.nominal_arrival_rate_rps = declared(arrival);
    staged.worker.current_queue_depth = declared(initial);
    staged.worker.max_queue_capacity = declared(capacity);
    staged.worker.retry_probability = declared(0);
    staged.worker.max_retry_attempts = {0, ProvenanceSource::CONFIGURED, staged.acquired, staged.freshness};
    model = std::move(staged);
    return true;
}

bool evaluate(CausalDagEngine& observed, const Expected& expected, const Model& model,
              const std::string& model_digest, std::string& output, std::string& reason) {
    const auto fail = [&](const char* value) { reason = value; return false; };
    if (model.max_work < 12) return fail("COMPUTE_BUDGET");
    if (model.target != expected.child_process_id || !model.acquired ||
        !model.window_start || model.window_start >= expected.cut_boottime_ns ||
        model.acquired > model.evaluated ||
        model.worker.validate_provenance(model.evaluated) != AssessmentCompleteness::COMPLETE)
        return fail("TARGET_OR_FRESHNESS");
    const auto parent = observed.get_node(expected.parent_process_id);
    const auto child = observed.get_node(expected.child_process_id);
    if (!parent || !child || canonical_process_id(*parent) != parent->id ||
        canonical_process_id(*child) != child->id || parent->host_boot_uuid != child->host_boot_uuid ||
        parent->cgroup_uuid != child->cgroup_uuid || parent->mnt_ns_id != child->mnt_ns_id ||
        !parent->exit_time_ns || !child->exit_time_ns ||
        parent->exit_time_ns > expected.cut_boottime_ns || child->exit_time_ns > expected.cut_boottime_ns)
        return fail("HISTORICAL_SCOPE");
    // Preserve every full observed anchor in the owned cgroup, including unresolved
    // namespace transitions. Their lack of an exit prevents claiming a complete scope.
    std::vector<std::string> members;
    bool membership_complete = true;
    bool protected_member = false;
    for (const auto& id : observed.topological_sort()) {
        const auto node = observed.get_node(id);
        if (!node || node->cgroup_uuid != child->cgroup_uuid || node->host_boot_uuid != child->host_boot_uuid ||
            !node->host_pid) continue;
        if (canonical_process_id(*node) != id || members.size() == 16) return fail("CGROUP_SCOPE_BOUNDS");
        members.push_back(id);
        membership_complete = membership_complete && node->exit_time_ns != 0 &&
            node->exit_time_ns <= expected.cut_boottime_ns;
        protected_member = protected_member || node->is_critical_service || node->host_pid == 1;
    }
    std::sort(members.begin(), members.end());
    d12_declared_topology_probe::Model topology;
    topology.process_role = "child-worker";
    topology.process_binding = "child";
    topology.service_role = "sink-service";
    topology.service_id = d12_declared_topology_probe::kSinkServiceId;
    topology.endpoint_role = "expected-endpoint";
    topology.freshness_window_ns = model.freshness;
    topology.topology_weight = 1;
    topology.dependencies.push_back({"child-worker", "sink-service", ServiceDependencyType::SERIAL_CHAIN});
    d12_declared_topology_probe::Report structural;
    if (!d12_declared_topology_probe::apply_model(observed, expected, topology, model.acquired,
                                                model.evaluated, structural)) return fail("DECLARATION_REFUSED");

    // service-rps is a declared end-to-end capacity for this standalone ACK transaction.
    // Only this declared provider-to-consumer mechanism enters SCM surgery.
    CausalDagEngine causal;
    auto worker = *child;
    worker.is_critical_service = worker.is_critical_service || model.protected_role == "child-worker";
    DagNode sink{std::string(d12_declared_topology_probe::kSinkServiceId), "configured ACK provider"};
    if (!causal.add_node(worker) || !causal.add_node(sink) ||
        !causal.add_edge(sink.id, worker.id, 1, EdgeType::ServiceDependence) || causal.has_cycle())
        return fail("CAUSAL_VIEW_REFUSED");
    SCMEngine scm;
    // This standalone model declares no replicated pool or quorum. Typed parameter
    // provenance was checked above; SCM receives only the explicit causal view.
    const bool protected_group = protected_member || model.protected_role != "sink-service";
    const std::array<std::pair<const char*, ContainmentActionType>, 5> actions{{
        {"HOLD", ContainmentActionType::SAFE_HOLD}, {"FREEZE", ContainmentActionType::CGROUP_FREEZE},
        {"BLOCK", ContainmentActionType::NETWORK_ISOLATE}, {"ISOLATE", ContainmentActionType::NETWORK_ISOLATE},
        {"TERMINATE", ContainmentActionType::KILL_PROCESS}}};
    std::ostringstream json;
    json << std::setprecision(17) << "{\"schema\":\"kargus.d15.local-consequence.v1\","
         << "\"model_scope\":\"DECLARED_RETROSPECTIVE_CONSTANT_QUEUE\",\"model_blake3\":" << std::quoted(model_digest)
         << ",\"graph_blake3\":" << std::quoted(model.graph) << ",\"basis_blake3\":" << std::quoted(model.basis)
         << ",\"target\":" << std::quoted(child->id) << ",\"cut_boottime_ns\":" << expected.cut_boottime_ns
         << ",\"configuration_clock\":\"HOST_MONOTONIC\",\"acquired_monotonic_ns\":" << model.acquired
         << ",\"evaluated_monotonic_ns\":" << model.evaluated
         << ",\"scope_process_ids\":[";
    for (size_t i = 0; i < members.size(); ++i) {
        if (i) json << ',';
        json << std::quoted(members[i]);
    }
    json << "],\"membership_complete\":" << (membership_complete ? "true" : "false")
         << ",\"historical_authority\":false,\"calibrated_probability_available\":false,"
         << "\"observations_preserved\":true,\"configured_edges\":1,\"causal_edges\":1,"
         << "\"inputs\":{\"arrival_rps\":" << model.worker.nominal_arrival_rate_rps.value
         << ",\"service_rps\":" << model.worker.aggregate_capacity_rps.value
         << ",\"initial_requests\":" << model.worker.current_queue_depth.value
         << ",\"capacity_requests\":" << model.worker.max_queue_capacity.value
         << ",\"horizon_ms\":" << model.horizon_ms
         << ",\"retry_probability\":0,\"max_retry_attempts\":0,\"provenance\":\"CONFIGURED\","
         << "\"offered_arrivals\":\"exogenous-continue-during-interruption\"},\"actions\":[";
    bool first = true;
    for (const auto& [name, action] : actions) {
        const bool hold = action == ContainmentActionType::SAFE_HOLD;
        const bool terminate = action == ContainmentActionType::KILL_PROCESS;
        const auto surgery = scm.perform_graph_surgery(causal, child->id, action);
        const size_t affected = hold ? 0 : (terminate ? 1 : members.size());
        const double service = hold ? model.worker.aggregate_capacity_rps.value : 0;
        const double arrival = model.worker.nominal_arrival_rate_rps.value;
        const double horizon = model.horizon_ms / 1000;
        const double initial = model.worker.current_queue_depth.value;
        auto queue = FluidQueueSimulator::solve_exact_piecewise_linear(
            arrival, service, initial, model.worker.max_queue_capacity.value, horizon);
        const double arrivals = arrival * horizon;
        if (terminate) {
            // Destruction discards the worker-owned queue. Future offered requests fail.
            queue.final_queue_depth = 0;
            queue.peak_queue_depth = initial;
            queue.dropped_requests = initial + arrivals;
        }
        const double completed = initial + arrivals - queue.final_queue_depth - queue.dropped_requests;
        const char* verdict = "CONDITIONAL_FEASIBLE";
        if (terminate) verdict = "VETO_DESTRUCTIVE";
        else if (!hold && (protected_group || surgery.violates_critical_invariant)) verdict = "VETO_PROTECTED";
        else if (!hold && !membership_complete) verdict = "UNKNOWN_MEMBERSHIP";
        else if (affected > model.max_affected) verdict = "VETO_SCOPE";
        else if (queue.dropped_requests > model.maximum_lost) verdict = "VETO_LOSS";
        if (!first) json << ',';
        first = false;
        json << "{\"action\":" << std::quoted(name) << ",\"verdict\":" << std::quoted(verdict)
             << ",\"effective_service_rps\":" << service << ",\"arrivals\":" << arrivals
             << ",\"completed\":" << completed << ",\"dropped\":" << queue.dropped_requests
             << ",\"final_queue\":" << queue.final_queue_depth << ",\"peak_queue\":" << queue.peak_queue_depth
             << ",\"affected_process_count\":" << affected
             << ",\"clamped_state\":" << static_cast<unsigned>(surgery.clamped_state)
             << ",\"severed_causal_edges\":" << (hold ? 0 : surgery.severed_edges.size())
             << ",\"authority\":false,\"is_executable\":false}";
    }
    json << ']';
    const auto certificate = digest(json.str() + '}');
    json << ",\"certificate_blake3\":" << std::quoted(certificate) << '}';
    output = json.str();
    return true;
}

int run_cli(int argc, char** argv) {
    std::string reason{"INVALID_ARGUMENTS"};
    const auto refuse = [&]() {
        std::cout << "{\"status\":\"UNKNOWN\",\"reason\":" << std::quoted(reason)
                  << ",\"authority\":false,\"is_executable\":false}\n";
        return 2;
    };
    if (argc != 8) return refuse();
    Expected expected;
    if (!d12_graph_snapshot_probe::parse_cut(argv[2], expected.cut_boottime_ns)) return refuse();
    expected.parent_process_id = argv[3];
    expected.child_process_id = argv[4];
    expected.marker_path = argv[5];
    expected.socket_endpoint = argv[6];
    std::vector<uint8_t> snapshot, input;
    if (!d12_graph_snapshot_probe::read_snapshot(argv[1], snapshot) ||
        d12_graph_snapshot_probe::inspect(snapshot, expected).code != "CONTENT_MATCH") {
        reason = "SNAPSHOT_BINDING";
        return refuse();
    }
    Model model;
    if (!d12_declared_topology_probe::read_model_file(argv[7], input)) {
        reason = "MODEL_READ";
        return refuse();
    }
    if (!parse_model(input, model, reason)) return refuse();
    struct timespec stamp {};
    if (::clock_gettime(CLOCK_MONOTONIC, &stamp) != 0 || stamp.tv_sec < 0 || stamp.tv_nsec < 0 ||
        stamp.tv_nsec >= 1'000'000'000 || static_cast<uint64_t>(stamp.tv_sec) >
        (std::numeric_limits<uint64_t>::max() - static_cast<uint64_t>(stamp.tv_nsec)) / 1'000'000'000ULL) {
        reason = "CONFIGURATION_CLOCK";
        return refuse();
    }
    const auto now = static_cast<uint64_t>(stamp.tv_sec) * 1'000'000'000ULL + static_cast<uint64_t>(stamp.tv_nsec);
    if (now < model.evaluated || now - model.acquired > model.freshness) {
        reason = "CONFIGURATION_STALE";
        return refuse();
    }
    if (model.graph != digest(snapshot)) { reason = "GRAPH_DIGEST"; return refuse(); }
    CausalDagEngine observed;
    d12_graph_snapshot_probe::Reader reader{snapshot};
    if (observed.restore_checkpoint(d12_graph_snapshot_probe::read_checkpoint_bytes, &reader,
            snapshot.size(), expected.cut_boottime_ns) != CausalDagEngine::CheckpointStatus::kOk ||
        reader.offset != snapshot.size()) { reason = "SNAPSHOT_RESTORE"; return refuse(); }
    std::string result;
    if (!evaluate(observed, expected, model, digest(input), result, reason)) return refuse();
    std::cout << result << '\n';
    return 0;
}
} // namespace d15_local_consequence

#ifndef KARGUS_D15_LOCAL_CONSEQUENCE_NO_MAIN
int main(int argc, char** argv) { return d15_local_consequence::run_cli(argc, argv); }
#endif

#define KARGUS_D12_GRAPH_SNAPSHOT_PROBE_NO_MAIN
#include "d12_graph_snapshot_probe.cpp"
#include "kargus/assess/typed_service.hpp"

#include <cmath>
#include <ctime>
#include <sstream>
#include <unordered_set>

namespace d12_declared_topology_probe {

using namespace d12_graph_snapshot_probe;
using kargus::assess::AssessmentCompleteness;
using kargus::assess::CausalDagEngine;
using kargus::assess::DagNode;
using kargus::assess::EdgeType;
using kargus::assess::ProvenanceSource;
using kargus::assess::ServiceDependencyType;
using kargus::assess::TypedServiceEdge;

constexpr std::size_t kModelByteLimit = 4096;
constexpr std::size_t kModelLineLimit = 16;
constexpr std::uint64_t kFreshnessWindowMaxNs = 60'000'000'000ULL;
constexpr std::string_view kModelId = "d12-minimum-topology-v1";
constexpr std::string_view kSinkServiceId = "service:d12:sink-service";

struct Dependency {
    std::string source_role;
    std::string target_role;
    ServiceDependencyType type{ServiceDependencyType::UNSUPPORTED};
};

struct Model {
    std::string id;
    std::string process_role;
    std::string process_binding;
    std::string service_role;
    std::string service_id;
    std::string endpoint_role;
    std::uint64_t freshness_window_ns{};
    double topology_weight{};
    std::vector<Dependency> dependencies;
};

struct Report {
    std::string code{"INVALID_INPUT"};
    std::uint64_t cut_boottime_ns{};
    std::uint64_t model_acquired_boottime_ns{};
    std::uint64_t evaluated_boottime_ns{};
    std::size_t snapshot_bytes{};
    std::size_t configured_node_count{};
    std::size_t configured_edge_count{};
    bool observation_projection_unchanged{};
};

struct NodeMetadata {
    DagNode node;
};

struct ObservedProjection {
    std::vector<kargus::assess::DagEdge> edges;
    std::vector<NodeMetadata> endpoint_nodes;
};

bool same_node_metadata(const DagNode& a, const DagNode& b) {
    return a.id == b.id && a.label == b.label && a.risk_state == b.risk_state &&
        a.birth_boottime_ns == b.birth_boottime_ns && a.exit_time_ns == b.exit_time_ns &&
        a.host_pid == b.host_pid && a.uid == b.uid && a.binary_path == b.binary_path &&
        a.is_critical_service == b.is_critical_service &&
        a.traversal_uncertainty == b.traversal_uncertainty && a.parent_pid == b.parent_pid &&
        a.parent_node_id == b.parent_node_id && a.host_boot_uuid == b.host_boot_uuid &&
        a.cgroup_uuid == b.cgroup_uuid && a.mnt_ns_id == b.mnt_ns_id;
}

bool capture_observed_projection(const CausalDagEngine& graph, ObservedProjection& out) {
    ObservedProjection staged;
    for (const auto& edge : graph.get_edges()) {
        if (edge.edge_type != EdgeType::Lineage && edge.edge_type != EdgeType::FileObservation &&
            edge.edge_type != EdgeType::SocketObservation) continue;
        const auto source = graph.get_node(edge.source);
        const auto target = graph.get_node(edge.target);
        if (!source || !target) return false;
        staged.edges.push_back(edge);
        staged.endpoint_nodes.push_back(NodeMetadata{*source});
        staged.endpoint_nodes.push_back(NodeMetadata{*target});
    }
    out = std::move(staged);
    return true;
}

bool same_observed_projection(const ObservedProjection& a, const ObservedProjection& b) {
    if (a.edges.size() != b.edges.size() || a.endpoint_nodes.size() != b.endpoint_nodes.size())
        return false;
    for (std::size_t i = 0; i < a.edges.size(); ++i) {
        const auto& x = a.edges[i];
        const auto& y = b.edges[i];
        if (x.source != y.source || x.target != y.target || x.weight != y.weight ||
            x.edge_type != y.edge_type ||
            !same_node_metadata(a.endpoint_nodes[i * 2].node, b.endpoint_nodes[i * 2].node) ||
            !same_node_metadata(a.endpoint_nodes[i * 2 + 1].node, b.endpoint_nodes[i * 2 + 1].node))
            return false;
    }
    return true;
}

bool parse_dependency_type(std::string_view text, ServiceDependencyType& out) {
    if (text == "SERIAL_CHAIN") out = ServiceDependencyType::SERIAL_CHAIN;
    else if (text == "PARALLEL_REDUNDANT") out = ServiceDependencyType::PARALLEL_REDUNDANT;
    else if (text == "QUORUM_CONSENSUS") out = ServiceDependencyType::QUORUM_CONSENSUS;
    else if (text == "SHARED_RESOURCE") out = ServiceDependencyType::SHARED_RESOURCE;
    else return false;
    return true;
}

bool parse_u64(std::string_view text, std::uint64_t& value) {
    if (text.empty()) return false;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value, 10);
    return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size();
}

bool parse_weight(std::string_view text, double& value) {
    if (text.empty()) return false;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value,
        std::chars_format::general);
    return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() &&
        std::isfinite(value) && value > 0.0 && value <= 1.0;
}

bool parse_model(std::span<const std::uint8_t> bytes, Model& out, std::string& code) {
    const auto fail = [&](const char* reason) { code = reason; return false; };
    if (bytes.empty() || bytes.size() > kModelByteLimit) return fail("MODEL_SIZE_REFUSED");
    for (const auto byte : bytes) {
        if (byte != '\n' && (byte < 0x20 || byte > 0x7e)) return fail("MODEL_ASCII_REFUSED");
    }

    Model staged;
    bool header = false, model_id = false, process_role = false, service = false;
    bool service_endpoint = false, freshness = false, topology_weight = false;
    std::istringstream input(std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    std::string line;
    std::size_t line_count = 0;
    while (std::getline(input, line)) {
        if (line.empty()) continue;
        if (line.size() > 256 || ++line_count > kModelLineLimit) return fail("MODEL_SIZE_REFUSED");
        std::istringstream row(line);
        std::string key, a, b, c, extra;
        if (!(row >> key)) return fail("MODEL_SYNTAX_REFUSED");
        if (key == "KARGUS_D12_TOPOLOGY") {
            if (header || !(row >> a) || (row >> extra) || a != "1") return fail("MODEL_VERSION_REFUSED");
            header = true;
        } else if (key == "model") {
            if (model_id || !(row >> a) || (row >> extra)) return fail("MODEL_SYNTAX_REFUSED");
            staged.id = a;
            model_id = true;
        } else if (key == "process-role") {
            if (process_role || !(row >> a >> b) || (row >> extra)) return fail("MODEL_SYNTAX_REFUSED");
            staged.process_role = a;
            staged.process_binding = b;
            process_role = true;
        } else if (key == "service") {
            if (service || !(row >> a >> b) || (row >> extra)) return fail("MODEL_SYNTAX_REFUSED");
            staged.service_role = a;
            staged.service_id = b;
            service = true;
        } else if (key == "service-endpoint") {
            if (service_endpoint || !(row >> a >> b) || (row >> extra)) return fail("MODEL_SYNTAX_REFUSED");
            if (a != "sink-service" || b != "expected-endpoint") return fail("ROLE_MISMATCH");
            staged.endpoint_role = b;
            service_endpoint = true;
        } else if (key == "freshness-window-ns") {
            if (freshness || !(row >> a) || (row >> extra) ||
                !parse_u64(a, staged.freshness_window_ns) ||
                staged.freshness_window_ns == 0 || staged.freshness_window_ns > kFreshnessWindowMaxNs)
                return fail("MODEL_FRESHNESS_REFUSED");
            freshness = true;
        } else if (key == "topology-weight") {
            if (topology_weight || !(row >> a) || (row >> extra) ||
                !parse_weight(a, staged.topology_weight)) return fail("MODEL_WEIGHT_REFUSED");
            topology_weight = true;
        } else if (key == "dependency") {
            if (!(row >> a >> b >> c) || (row >> extra) || staged.dependencies.size() >= 8)
                return fail("MODEL_SYNTAX_REFUSED");
            Dependency edge;
            edge.source_role = a;
            edge.target_role = b;
            if (!parse_dependency_type(c, edge.type)) return fail("MODEL_TYPE_REFUSED");
            for (const auto& prior : staged.dependencies)
                if (prior.source_role == edge.source_role && prior.target_role == edge.target_role)
                    return fail("MODEL_DUPLICATE_EDGE");
            staged.dependencies.push_back(std::move(edge));
        } else {
            return fail("MODEL_FIELD_REFUSED");
        }
    }

    if (!header || !model_id) return fail("MODEL_VERSION_REFUSED");
    if (staged.id != kModelId) return fail("MODEL_VERSION_REFUSED");
    if (!process_role || staged.process_role != "child-worker" || staged.process_binding != "child")
        return fail("ROLE_MISMATCH");
    if (!service || staged.service_role != "sink-service" || staged.service_id != kSinkServiceId ||
        !service_endpoint || staged.endpoint_role != "expected-endpoint") return fail("ROLE_MISMATCH");
    if (!freshness || !topology_weight || staged.dependencies.empty())
        return fail("MODEL_INCOMPLETE");
    out = std::move(staged);
    code = "MODEL_VALID";
    return true;
}

bool has_observed_endpoint(const CausalDagEngine& graph, std::string_view child,
                           std::string_view endpoint) {
    return std::any_of(graph.get_edges().begin(), graph.get_edges().end(), [&](const auto& edge) {
        return edge.edge_type == EdgeType::SocketObservation && edge.source == child &&
            edge.target == endpoint && graph.has_node(edge.target);
    });
}

bool apply_model(CausalDagEngine& graph, const Expected& expected, const Model& model,
                 std::uint64_t acquired_ns, std::uint64_t now_ns, Report& report) {
    const auto fail = [&](const char* code) { report.code = code; return false; };
    if (!acquired_ns || !now_ns || now_ns < acquired_ns ||
        now_ns - acquired_ns > model.freshness_window_ns) return fail("MODEL_STALE");
    if (model.process_role != "child-worker" || model.process_binding != "child" ||
        !graph.has_node(expected.child_process_id)) return fail("ROLE_MISMATCH");
    if (model.service_role != "sink-service" || model.service_id != kSinkServiceId ||
        model.endpoint_role != "expected-endpoint" ||
        !has_observed_endpoint(graph, expected.child_process_id, expected.socket_endpoint))
        return fail("ENDPOINT_MISMATCH");

    // D12's snapshot carries observations, not declarations. Reject an older
    // pre-populated service edge so this fixture remains the sole model source.
    for (const auto& edge : graph.get_edges())
        if (edge.edge_type == EdgeType::ServiceDependence) return fail("PREEXISTING_DECLARATION");

    ObservedProjection before;
    if (!capture_observed_projection(graph, before)) return fail("GRAPH_INVALID");
    const DagNode sink_node{model.service_id, "configured sink-service"};
    if (graph.has_node(sink_node.id) || !graph.add_node(sink_node)) return fail("ROLE_MISMATCH");

    std::vector<TypedServiceEdge> declarations;
    declarations.reserve(model.dependencies.size());
    for (const auto& dependency : model.dependencies) {
        const auto role_id = [&](const std::string& role) -> std::string {
            if (role == "child-worker") return expected.child_process_id;
            if (role == "sink-service") return model.service_id;
            return {};
        };
        const auto source = role_id(dependency.source_role);
        const auto target = role_id(dependency.target_role);
        if (source.empty() || target.empty() || source == target) return fail("ROLE_MISMATCH");
        if (!graph.add_service_dependency(source, target, model.topology_weight))
            return fail("TOPOLOGY_REJECTED");
        TypedServiceEdge edge;
        edge.source_id = source;
        edge.target_id = target;
        edge.dependency_type = dependency.type;
        edge.provenance = ProvenanceSource::CONFIGURED;
        edge.acquired_timestamp_ns = acquired_ns;
        edge.freshness_window_ns = model.freshness_window_ns;
        edge.is_os_lineage = false;
        edge.traffic_weight = model.topology_weight;
        declarations.push_back(std::move(edge));
    }

    std::vector<TypedServiceEdge> validated;
    const auto status = kargus::assess::DagViewAdapter::extract_service_edges(
        graph, now_ns, declarations, validated);
    if (status != AssessmentCompleteness::COMPLETE || validated.size() != declarations.size())
        return fail("MODEL_PROVENANCE_REFUSED");
    ObservedProjection after;
    if (!capture_observed_projection(graph, after) || !same_observed_projection(before, after))
        return fail("OBSERVATION_CHANGED");
    report.configured_node_count = 1;
    report.configured_edge_count = validated.size();
    report.observation_projection_unchanged = true;
    report.code = "TOPOLOGY_VALID";
    return true;
}

bool read_model_file(const char* path, std::vector<std::uint8_t>& bytes) {
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat metadata {};
    const bool valid = ::fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
        metadata.st_size > 0 && static_cast<std::uint64_t>(metadata.st_size) <= kModelByteLimit;
    if (!valid) { ::close(fd); return false; }
    try { bytes.resize(static_cast<std::size_t>(metadata.st_size)); }
    catch (...) { ::close(fd); return false; }
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const auto count = ::read(fd, bytes.data() + offset, bytes.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { ::close(fd); bytes.clear(); return false; }
        offset += static_cast<std::size_t>(count);
    }
    std::uint8_t extra{};
    const auto trailing = ::read(fd, &extra, 1);
    const bool closed = ::close(fd) == 0;
    if (trailing != 0 || !closed) { bytes.clear(); return false; }
    return true;
}

bool boottime_now_ns(std::uint64_t& value) {
#if defined(CLOCK_BOOTTIME)
    struct timespec now {};
    if (::clock_gettime(CLOCK_BOOTTIME, &now) != 0 || now.tv_sec < 0 || now.tv_nsec < 0 ||
        now.tv_nsec >= 1'000'000'000) return false;
    const auto seconds = static_cast<std::uint64_t>(now.tv_sec);
    if (seconds > (std::numeric_limits<std::uint64_t>::max() -
        static_cast<std::uint64_t>(now.tv_nsec)) / 1'000'000'000ULL) return false;
    value = seconds * 1'000'000'000ULL + static_cast<std::uint64_t>(now.tv_nsec);
    return value != 0;
#else
    (void)value;
    return false;
#endif
}

void print_report(const Report& report) {
    const bool matched = report.code == "TOPOLOGY_VALID";
    std::cout << "{\"check\":\"NATIVE_DECLARED_TOPOLOGY_CHECK\",\"content_status\":\""
              << (matched ? "MATCH" : "REFUSED") << "\",\"code\":\"" << report.code
              << "\",\"cut_boottime_ns\":" << report.cut_boottime_ns
              << ",\"model_acquired_boottime_ns\":" << report.model_acquired_boottime_ns
              << ",\"evaluated_boottime_ns\":" << report.evaluated_boottime_ns
              << ",\"snapshot_bytes\":" << report.snapshot_bytes
              << ",\"configured_nodes\":" << report.configured_node_count
              << ",\"configured_edges\":" << report.configured_edge_count
              << ",\"observation_projection_unchanged\":"
              << (report.observation_projection_unchanged ? "true" : "false")
              << ",\"model_scope\":\"TOPOLOGY_ONLY\",\"quantitative_consequence\":\"UNKNOWN\""
              << ",\"system_acceptance\":\"NOT_CLAIMED\"}\n";
}

int run_cli(int argc, char** argv) {
    if (argc != 8) { print_report(Report{}); return 2; }
    Expected expected;
    if (!parse_cut(argv[2], expected.cut_boottime_ns)) {
        Report report; report.code = "INVALID_INPUT"; print_report(report); return 2;
    }
    expected.parent_process_id = argv[3];
    expected.child_process_id = argv[4];
    expected.marker_path = argv[5];
    expected.socket_endpoint = argv[6];
    std::vector<std::uint8_t> snapshot;
    if (!read_snapshot(argv[1], snapshot)) {
        Report report; report.cut_boottime_ns = expected.cut_boottime_ns;
        report.code = "SNAPSHOT_READ_REFUSED"; print_report(report); return 2;
    }
    Report report;
    report.cut_boottime_ns = expected.cut_boottime_ns;
    report.snapshot_bytes = snapshot.size();
    const auto content = inspect(snapshot, expected);
    if (content.code != "CONTENT_MATCH") {
        report.code = content.code; print_report(report); return 2;
    }

    CausalDagEngine graph;
    Reader reader{snapshot};
    if (graph.restore_checkpoint(read_checkpoint_bytes, &reader, snapshot.size(),
            expected.cut_boottime_ns) != CausalDagEngine::CheckpointStatus::kOk ||
        reader.offset != snapshot.size()) {
        report.code = "SNAPSHOT_REFUSED"; print_report(report); return 2;
    }

    std::vector<std::uint8_t> model_bytes;
    if (!read_model_file(argv[7], model_bytes)) {
        report.code = "MODEL_READ_REFUSED"; print_report(report); return 2;
    }
    if (!boottime_now_ns(report.model_acquired_boottime_ns)) {
        report.code = "CLOCK_UNAVAILABLE"; print_report(report); return 2;
    }
    Model model;
    if (!parse_model(model_bytes, model, report.code)) { print_report(report); return 2; }
    if (!boottime_now_ns(report.evaluated_boottime_ns)) {
        report.code = "CLOCK_UNAVAILABLE"; print_report(report); return 2;
    }
    if (!apply_model(graph, expected, model, report.model_acquired_boottime_ns,
            report.evaluated_boottime_ns, report)) { print_report(report); return 2; }
    print_report(report);
    return 0;
}

} // namespace d12_declared_topology_probe

#ifndef KARGUS_D12_DECLARED_TOPOLOGY_PROBE_NO_MAIN
int main(int argc, char** argv) {
    return d12_declared_topology_probe::run_cli(argc, argv);
}
#endif

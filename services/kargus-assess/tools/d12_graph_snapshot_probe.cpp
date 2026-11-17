#include "kargus/assess/dag_engine.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <charconv>
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace d12_graph_snapshot_probe {

using kargus::assess::CausalDagEngine;
using kargus::assess::DagEdge;
using kargus::assess::DagNode;
using kargus::assess::EdgeType;

constexpr std::uint64_t kSnapshotByteLimit = 64ULL * 1024 * 1024;

struct Expected {
    std::uint64_t cut_boottime_ns{};
    std::string parent_process_id;
    std::string child_process_id;
    std::string marker_path;
    std::string socket_endpoint;
};

struct Report {
    std::string code{"INVALID_INPUT"};
    std::uint64_t cut_boottime_ns{};
    std::size_t snapshot_bytes{};
    std::size_t node_count{};
    std::size_t edge_count{};
    bool parent_anchor{};
    bool child_anchor{};
    bool lineage{};
    bool marker_observation{};
    bool socket_observation{};
};

struct Reader {
    std::span<const std::uint8_t> bytes;
    std::size_t offset{};
};

bool read_checkpoint_bytes(void* context, std::span<std::uint8_t> output) {
    auto& reader = *static_cast<Reader*>(context);
    if (reader.offset > reader.bytes.size() ||
        output.size() > reader.bytes.size() - reader.offset) return false;
    std::copy_n(reader.bytes.begin() + static_cast<std::ptrdiff_t>(reader.offset),
        output.size(), output.begin());
    reader.offset += output.size();
    return true;
}

std::string canonical_process_id(const DagNode& node) {
    if (node.host_boot_uuid.empty() || node.cgroup_uuid.empty() || !node.birth_boottime_ns ||
        !node.host_pid || !node.mnt_ns_id) return {};
    return "proc:v1:" + node.host_boot_uuid + ":" + node.cgroup_uuid + ":" +
        std::to_string(node.birth_boottime_ns) + ":" + std::to_string(node.host_pid) + ":" +
        std::to_string(node.mnt_ns_id);
}

bool valid_socket_endpoint(std::string_view endpoint);

Report inspect(std::span<const std::uint8_t> snapshot, const Expected& expected) {
    Report report;
    report.cut_boottime_ns = expected.cut_boottime_ns;
    report.snapshot_bytes = snapshot.size();
    if (snapshot.empty() || snapshot.size() > kSnapshotByteLimit ||
        !expected.cut_boottime_ns || expected.parent_process_id.empty() ||
        expected.child_process_id.empty() || expected.parent_process_id == expected.child_process_id ||
        expected.marker_path.empty() || expected.marker_path.front() != '/' ||
        !valid_socket_endpoint(expected.socket_endpoint)) {
        report.code = "INVALID_INPUT";
        return report;
    }

    try {
        CausalDagEngine graph;
        Reader reader{snapshot};
        const auto restored = graph.restore_checkpoint(read_checkpoint_bytes, &reader,
            snapshot.size(), expected.cut_boottime_ns);
        if (restored != CausalDagEngine::CheckpointStatus::kOk || reader.offset != snapshot.size()) {
            report.code = "SNAPSHOT_REFUSED";
            return report;
        }
        report.node_count = graph.node_count();
        report.edge_count = graph.edge_count();

        const auto parent = graph.get_node(expected.parent_process_id);
        const auto child = graph.get_node(expected.child_process_id);
        report.parent_anchor = parent && canonical_process_id(*parent) == expected.parent_process_id &&
            parent->birth_boottime_ns <= expected.cut_boottime_ns &&
            (!parent->exit_time_ns || parent->exit_time_ns <= expected.cut_boottime_ns);
        report.child_anchor = child && canonical_process_id(*child) == expected.child_process_id &&
            child->birth_boottime_ns <= expected.cut_boottime_ns &&
            (!child->exit_time_ns || child->exit_time_ns <= expected.cut_boottime_ns);
        if (!report.parent_anchor || !report.child_anchor) {
            report.code = "ANCHOR_MISMATCH";
            return report;
        }

        const auto& edges = graph.get_edges();
        report.lineage = std::any_of(edges.begin(), edges.end(), [&](const DagEdge& edge) {
            return edge.source == expected.parent_process_id && edge.target == expected.child_process_id &&
                edge.edge_type == EdgeType::Lineage;
        });
        report.marker_observation = std::any_of(edges.begin(), edges.end(), [&](const DagEdge& edge) {
            if (edge.source != expected.child_process_id || edge.edge_type != EdgeType::FileObservation ||
                !std::string_view(edge.target).starts_with("file:")) return false;
            const auto resource = graph.get_node(edge.target);
            return resource && resource->label == expected.marker_path && resource->host_boot_uuid.empty() &&
                resource->cgroup_uuid.empty() && !resource->host_pid && !resource->birth_boottime_ns &&
                !resource->mnt_ns_id;
        });
        report.socket_observation = std::any_of(edges.begin(), edges.end(), [&](const DagEdge& edge) {
            return edge.source == expected.child_process_id && edge.target == expected.socket_endpoint &&
                edge.edge_type == EdgeType::SocketObservation && graph.has_node(expected.socket_endpoint);
        });
        if (!report.lineage || !report.marker_observation || !report.socket_observation) {
            report.code = "RELATION_MISSING";
            return report;
        }
        report.code = "CONTENT_MATCH";
        return report;
    } catch (...) {
        report.code = "SNAPSHOT_REFUSED";
        return report;
    }
}

bool read_snapshot(const char* path, std::vector<std::uint8_t>& bytes) {
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat metadata {};
    const bool valid = ::fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
        metadata.st_size > 0 && static_cast<std::uint64_t>(metadata.st_size) <= kSnapshotByteLimit;
    if (!valid) {
        ::close(fd);
        return false;
    }
    try {
        bytes.resize(static_cast<std::size_t>(metadata.st_size));
    } catch (...) {
        ::close(fd);
        return false;
    }
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const auto count = ::read(fd, bytes.data() + offset, bytes.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            ::close(fd);
            bytes.clear();
            return false;
        }
        offset += static_cast<std::size_t>(count);
    }
    std::uint8_t extra{};
    const auto trailing = ::read(fd, &extra, 1);
    const bool closed = ::close(fd) == 0;
    if (trailing != 0 || !closed) {
        bytes.clear();
        return false;
    }
    return true;
}

bool parse_cut(const char* text, std::uint64_t& cut) {
    const std::string_view input(text);
    if (input.empty()) return false;
    const auto parsed = std::from_chars(input.data(), input.data() + input.size(), cut, 10);
    return parsed.ec == std::errc{} && parsed.ptr == input.data() + input.size() && cut != 0;
}

bool valid_socket_endpoint(std::string_view endpoint) {
    constexpr std::string_view prefix = "endpoint:net:";
    if (!endpoint.starts_with(prefix)) return false;
    const auto value = endpoint.substr(prefix.size());
    const auto separator = value.rfind(':');
    if (separator == std::string_view::npos || separator == 0 || separator + 1 == value.size())
        return false;
    const auto address = value.substr(0, separator);
    const auto port_text = value.substr(separator + 1);
    unsigned port{};
    const auto parsed = std::from_chars(port_text.data(), port_text.data() + port_text.size(), port, 10);
    if (parsed.ec != std::errc{} || parsed.ptr != port_text.data() + port_text.size() ||
        port == 0 || port > 65535 || std::to_string(port) != port_text) return false;
    const std::string address_text(address);
    std::array<std::uint8_t, 16> address_bytes{};
    return ::inet_pton(AF_INET, address_text.c_str(), address_bytes.data()) == 1 ||
        ::inet_pton(AF_INET6, address_text.c_str(), address_bytes.data()) == 1;
}

void print_report(const Report& report) {
    const bool matched = report.code == "CONTENT_MATCH";
    std::cout << "{\"check\":\"NATIVE_SNAPSHOT_CONTENT_CHECK\",\"content_status\":\""
              << (matched ? "MATCH" : "REFUSED") << "\",\"code\":\"" << report.code
              << "\",\"cut_boottime_ns\":" << report.cut_boottime_ns
              << ",\"snapshot_bytes\":" << report.snapshot_bytes
              << ",\"node_count\":" << report.node_count
              << ",\"edge_count\":" << report.edge_count
              << ",\"checks\":{\"parent_anchor\":" << (report.parent_anchor ? "true" : "false")
              << ",\"child_anchor\":" << (report.child_anchor ? "true" : "false")
              << ",\"lineage\":" << (report.lineage ? "true" : "false")
              << ",\"marker_file_observation\":" << (report.marker_observation ? "true" : "false")
              << ",\"socket_observation\":" << (report.socket_observation ? "true" : "false")
              << "},\"run_provenance\":\"NOT_CHECKED\",\"system_acceptance\":\"NOT_CLAIMED\"}\n";
}

int run_cli(int argc, char** argv) {
    if (argc != 7) {
        print_report(Report{});
        return 2;
    }
    Expected expected;
    if (!parse_cut(argv[2], expected.cut_boottime_ns)) {
        Report report;
        report.code = "INVALID_INPUT";
        print_report(report);
        return 2;
    }
    expected.parent_process_id = argv[3];
    expected.child_process_id = argv[4];
    expected.marker_path = argv[5];
    expected.socket_endpoint = argv[6];
    std::vector<std::uint8_t> snapshot;
    if (!read_snapshot(argv[1], snapshot)) {
        Report report;
        report.cut_boottime_ns = expected.cut_boottime_ns;
        report.code = "SNAPSHOT_READ_REFUSED";
        print_report(report);
        return 2;
    }
    const auto report = inspect(snapshot, expected);
    print_report(report);
    return report.code == "CONTENT_MATCH" ? 0 : 2;
}

}  // namespace d12_graph_snapshot_probe

#ifndef KARGUS_D12_GRAPH_SNAPSHOT_PROBE_NO_MAIN
int main(int argc, char** argv) {
    return d12_graph_snapshot_probe::run_cli(argc, argv);
}
#endif

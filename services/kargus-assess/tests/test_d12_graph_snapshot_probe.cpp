#define KARGUS_D12_GRAPH_SNAPSHOT_PROBE_NO_MAIN
#include "../tools/d12_graph_snapshot_probe.cpp"

#include <cstdint>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <iostream>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

using namespace d12_graph_snapshot_probe;
using namespace kargus::assess;

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

struct Identity {
    ProcessIdentity value;
    NodeId id;
};

Identity identity(std::uint32_t pid, std::uint64_t birth) {
    ProcessIdentity value{"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "7001", birth, pid, 77};
    const auto id = "proc:v1:" + value.host_boot_uuid + ":" + value.cgroup_uuid + ":" +
        std::to_string(value.birth_boottime_ns) + ":" + std::to_string(value.host_pid) + ":" +
        std::to_string(value.mount_namespace_id);
    return {std::move(value), id};
}

struct Fixture {
    std::vector<std::uint8_t> snapshot;
    Expected expected;
};

Fixture make_fixture(bool lineage = true, bool marker = true, bool socket = true,
                     std::string remote_ip = "127.0.0.1") {
    constexpr std::uint64_t now = 1000;
    const auto parent = identity(40, 100);
    const auto child = identity(41, 200);
    CausalDagEngine graph;

    const auto add_process = [&](const Identity& process, std::string event_id,
                                 const NodeId& parent_id = {}) {
        DagNode event;
        event.id = event_id;
        event.label = event_id;
        event.binary_path = "/usr/bin/fixture";
        event.parent_node_id = parent_id;
        event.parent_pid = parent_id.empty() ? 0 : 40;
        event.host_boot_uuid = process.value.host_boot_uuid;
        event.cgroup_uuid = process.value.cgroup_uuid;
        event.birth_boottime_ns = process.value.birth_boottime_ns;
        event.host_pid = process.value.host_pid;
        event.mnt_ns_id = process.value.mount_namespace_id;
        require(graph.project_current_exec(process.value, event,
            std::string(CausalDagEngine::EXEC_REVISION_ID_PREFIX) + event.id,
            process.value.birth_boottime_ns + 10, now) == ExecProjectionStatus::kAdded,
            "fixture process projection failed");
    };
    add_process(parent, "parent-exec");
    add_process(child, "child-exec", lineage ? parent.id : NodeId{});

    if (marker) {
        ParsedFileOpen file;
        file.event_id = "marker-open";
        file.host_boot_uuid = child.value.host_boot_uuid;
        file.cgroup_uuid = child.value.cgroup_uuid;
        file.birth_time_ns = child.value.birth_boottime_ns;
        file.host_pid = child.value.host_pid;
        file.mnt_ns_id = child.value.mount_namespace_id;
        file.file_path = "/tmp/d12-marker";
        file.device_id = 8;
        file.inode = 9001;
        require(graph.record_file_open(file), "fixture file observation failed");
    }
    if (socket) {
        ParsedSocketConnect connect;
        connect.event_id = "loopback-connect";
        connect.host_boot_uuid = child.value.host_boot_uuid;
        connect.cgroup_uuid = child.value.cgroup_uuid;
        connect.birth_time_ns = child.value.birth_boottime_ns;
        connect.host_pid = child.value.host_pid;
        connect.mnt_ns_id = child.value.mount_namespace_id;
        connect.remote_ip = remote_ip;
        connect.remote_port = 9443;
        require(graph.record_socket_connect(connect), "fixture socket observation failed");
    }

    CausalDagEngine checkpoint_graph;
    if (!lineage) {
        const auto parent_node = graph.get_node(parent.id);
        require(parent_node && checkpoint_graph.add_node(*parent_node),
            "fixture isolated parent anchor copy failed");
    }
    for (const auto& edge : graph.get_edges()) {
        for (const auto& id : {edge.source, edge.target}) {
            if (checkpoint_graph.has_node(id)) continue;
            const auto node = graph.get_node(id);
            require(node.has_value() && checkpoint_graph.add_node(*node),
                "fixture graph-only node copy failed");
        }
        require(checkpoint_graph.add_edge(edge.source, edge.target, edge.weight, edge.edge_type),
            "fixture graph-only edge copy failed");
    }
    const auto write = [](void* raw, std::span<const std::uint8_t> bytes) {
        auto& output = *static_cast<std::vector<std::uint8_t>*>(raw);
        output.insert(output.end(), bytes.begin(), bytes.end());
        return true;
    };
    Fixture fixture;
    require(checkpoint_graph.write_checkpoint(write, &fixture.snapshot, kSnapshotByteLimit) ==
        CausalDagEngine::CheckpointStatus::kOk, "fixture graph checkpoint failed");
    fixture.expected = {now, parent.id, child.id, "/tmp/d12-marker",
        "endpoint:net:" + remote_ip + ":9443"};
    return fixture;
}

void expect_refusal(std::span<const std::uint8_t> snapshot, const Expected& expected,
                    const char* code) {
    const auto report = inspect(snapshot, expected);
    if (report.code != code) {
        std::cerr << "expected refusal=" << code << " actual=" << report.code << '\n';
        throw std::runtime_error("probe returned an unexpected refusal code");
    }
}

std::string write_temp_snapshot(std::span<const std::uint8_t> bytes) {
    std::array<char, 32> path{};
    constexpr char pattern[] = "/tmp/d12-probe-XXXXXX";
    std::copy(std::begin(pattern), std::end(pattern), path.begin());
    const int fd = ::mkstemp(path.data());
    require(fd >= 0, "temporary snapshot create failed");
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const auto count = ::write(fd, bytes.data() + offset, bytes.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        require(count > 0, "temporary snapshot write failed");
        offset += static_cast<std::size_t>(count);
    }
    require(::close(fd) == 0, "temporary snapshot close failed");
    return path.data();
}

struct CaptureStdout {
    std::ostringstream buffer;
    std::streambuf* prior{std::cout.rdbuf(buffer.rdbuf())};
    ~CaptureStdout() { std::cout.rdbuf(prior); }
};

int call_cli(const std::vector<std::string>& arguments, std::string& output) {
    std::vector<char*> argv;
    argv.reserve(arguments.size());
    for (const auto& argument : arguments)
        argv.push_back(const_cast<char*>(argument.c_str()));
    CaptureStdout capture;
    const int result = run_cli(static_cast<int>(argv.size()), argv.data());
    output = capture.buffer.str();
    return result;
}

bool is_machine_json(std::string_view output, std::string_view content_status,
                     std::string_view code) {
    const std::string expression =
        R"(^\{"check":"NATIVE_SNAPSHOT_CONTENT_CHECK","content_status":")" +
        std::string(content_status) + R"(","code":")" + std::string(code) +
        R"(","cut_boottime_ns":[0-9]+,"snapshot_bytes":[0-9]+,"node_count":[0-9]+,"edge_count":[0-9]+,"checks":\{"parent_anchor":(true|false),"child_anchor":(true|false),"lineage":(true|false),"marker_file_observation":(true|false),"socket_observation":(true|false)\},"run_provenance":"NOT_CHECKED","system_acceptance":"NOT_CLAIMED"\}\n$)";
    return std::regex_match(output.begin(), output.end(), std::regex(expression));
}

void test_cli_and_snapshot_path_refusals(const Fixture& fixture) {
    std::uint64_t cut{};
    require(parse_cut("1000", cut) && cut == 1000, "valid cut parse failed");
    for (const char* invalid : {"", "0", "-1", "1x", "18446744073709551616"})
        require(!parse_cut(invalid, cut), "invalid cut parse was accepted");

    const auto snapshot_path = write_temp_snapshot(fixture.snapshot);
    struct PathCleanup {
        std::vector<std::string> paths;
        ~PathCleanup() {
            for (const auto& path : paths)
                if (::unlink(path.c_str()) != 0) (void)::rmdir(path.c_str());
        }
    } cleanup{{snapshot_path}};
    std::vector<std::uint8_t> readback;
    require(read_snapshot(snapshot_path.c_str(), readback) && readback == fixture.snapshot,
        "regular snapshot read failed");

    std::string output;
    const std::vector<std::string> valid_args{"probe", snapshot_path, "1000",
        fixture.expected.parent_process_id, fixture.expected.child_process_id,
        fixture.expected.marker_path, fixture.expected.socket_endpoint};
    require(call_cli(valid_args, output) == 0 && is_machine_json(output, "MATCH", "CONTENT_MATCH"),
        "valid CLI snapshot did not return machine-readable content match");

    auto wrong_args = valid_args;
    wrong_args[6] = "endpoint:net:127.0.0.1:9444";
    require(call_cli(wrong_args, output) != 0 && is_machine_json(output, "REFUSED", "RELATION_MISSING"),
        "wrong CLI endpoint did not return machine-readable refusal");
    auto invalid_cut_args = valid_args;
    invalid_cut_args[2] = "18446744073709551616";
    require(call_cli(invalid_cut_args, output) != 0 && is_machine_json(output, "REFUSED", "INVALID_INPUT"),
        "overflow CLI cut did not return machine-readable refusal");

    std::array<char, 32> directory{};
    constexpr char directory_pattern[] = "/tmp/d12-dir-XXXXXX";
    std::copy(std::begin(directory_pattern), std::end(directory_pattern), directory.begin());
    require(::mkdtemp(directory.data()) != nullptr, "temporary directory create failed");
    cleanup.paths.emplace_back(directory.data());
    require(!read_snapshot(directory.data(), readback), "directory snapshot input was accepted");

    std::array<char, 32> fifo{};
    constexpr char fifo_pattern[] = "/tmp/d12-fifo-XXXXXX";
    std::copy(std::begin(fifo_pattern), std::end(fifo_pattern), fifo.begin());
    const int fifo_seed = ::mkstemp(fifo.data());
    require(fifo_seed >= 0 && ::close(fifo_seed) == 0 && ::unlink(fifo.data()) == 0 &&
        ::mkfifo(fifo.data(), 0600) == 0, "temporary FIFO create failed");
    cleanup.paths.emplace_back(fifo.data());
    require(!read_snapshot(fifo.data(), readback), "FIFO snapshot input was accepted");

    std::array<char, 32> oversized{};
    constexpr char oversized_pattern[] = "/tmp/d12-large-XXXXXX";
    std::copy(std::begin(oversized_pattern), std::end(oversized_pattern), oversized.begin());
    const int large_fd = ::mkstemp(oversized.data());
    require(large_fd >= 0 && ::ftruncate(large_fd, static_cast<off_t>(kSnapshotByteLimit + 1)) == 0 &&
        ::close(large_fd) == 0, "oversized sparse snapshot create failed");
    cleanup.paths.emplace_back(oversized.data());
    require(!read_snapshot(oversized.data(), readback), "oversized snapshot input was accepted");

    std::array<char, 32> symlink{};
    constexpr char symlink_pattern[] = "/tmp/d12-link-XXXXXX";
    std::copy(std::begin(symlink_pattern), std::end(symlink_pattern), symlink.begin());
    const int link_seed = ::mkstemp(symlink.data());
    require(link_seed >= 0 && ::close(link_seed) == 0 && ::unlink(symlink.data()) == 0 &&
        ::symlink(snapshot_path.c_str(), symlink.data()) == 0, "temporary symlink create failed");
    cleanup.paths.emplace_back(symlink.data());
    require(!read_snapshot(symlink.data(), readback), "symlink snapshot input was accepted");
    require(call_cli({"probe", symlink.data(), "1000", fixture.expected.parent_process_id,
        fixture.expected.child_process_id, fixture.expected.marker_path,
        fixture.expected.socket_endpoint}, output) != 0 &&
        is_machine_json(output, "REFUSED", "SNAPSHOT_READ_REFUSED"),
        "symlink CLI input did not return machine-readable refusal");
}

}  // namespace

int main() {
    auto fixture = make_fixture();
    const auto matched = inspect(fixture.snapshot, fixture.expected);
    require(matched.code == "CONTENT_MATCH" && matched.parent_anchor && matched.child_anchor &&
        matched.lineage && matched.marker_observation && matched.socket_observation,
        "valid fixture did not match all graph expectations");

    auto wrong_parent = fixture.expected;
    wrong_parent.parent_process_id = identity(99, 100).id;
    expect_refusal(fixture.snapshot, wrong_parent, "ANCHOR_MISMATCH");
    auto wrong_child = fixture.expected;
    wrong_child.child_process_id = identity(98, 200).id;
    expect_refusal(fixture.snapshot, wrong_child, "ANCHOR_MISMATCH");
    auto wrong_path = fixture.expected;
    wrong_path.marker_path = "/tmp/not-the-marker";
    expect_refusal(fixture.snapshot, wrong_path, "RELATION_MISSING");
    auto wrong_endpoint = fixture.expected;
    wrong_endpoint.socket_endpoint = "endpoint:net:127.0.0.1:9444";
    expect_refusal(fixture.snapshot, wrong_endpoint, "RELATION_MISSING");

    auto no_lineage = make_fixture(false);
    expect_refusal(no_lineage.snapshot, no_lineage.expected, "RELATION_MISSING");
    auto no_marker = make_fixture(true, false);
    expect_refusal(no_marker.snapshot, no_marker.expected, "RELATION_MISSING");
    auto no_socket = make_fixture(true, true, false);
    expect_refusal(no_socket.snapshot, no_socket.expected, "RELATION_MISSING");
    auto malformed_graph_endpoint = make_fixture(true, true, true, "not-an-ip");
    expect_refusal(malformed_graph_endpoint.snapshot, malformed_graph_endpoint.expected, "INVALID_INPUT");

    auto corrupt = fixture.snapshot;
    corrupt.back() ^= 1;
    expect_refusal(corrupt, fixture.expected, "SNAPSHOT_REFUSED");
    auto truncated = fixture.snapshot;
    truncated.pop_back();
    expect_refusal(truncated, fixture.expected, "SNAPSHOT_REFUSED");
    auto before_cut = fixture.expected;
    before_cut.cut_boottime_ns = 99;
    expect_refusal(fixture.snapshot, before_cut, "SNAPSHOT_REFUSED");
    auto invalid_path = fixture.expected;
    invalid_path.marker_path = "tmp/d12-marker";
    expect_refusal(fixture.snapshot, invalid_path, "INVALID_INPUT");
    auto invalid_endpoint = fixture.expected;
    invalid_endpoint.socket_endpoint = "endpoint:net:127.0.0.1:9443x";
    expect_refusal(fixture.snapshot, invalid_endpoint, "INVALID_INPUT");

    test_cli_and_snapshot_path_refusals(fixture);

    std::cout << "D12 native snapshot content fixture: 29 checks passed\n";
    return 0;
}

#define KARGUS_D12_GRAPH_SNAPSHOT_PROBE_NO_MAIN
#include "d12_graph_snapshot_probe.cpp"

#include "kargus/assess/local_support.hpp"
#include "kargus/assess/proto_decoder.hpp"
#include "blake3.h"

#include <fstream>
#include <iomanip>

namespace {
using namespace kargus::assess;
using namespace d12_graph_snapshot_probe;
constexpr std::string_view kHypothesis = "controlled-child-observed-marker-open-and-ack-sink-connect/v1";

std::array<uint8_t, 32> digest(std::span<const uint8_t> bytes) {
    blake3_hasher hash;
    blake3_hasher_init(&hash);
    blake3_hasher_update(&hash, bytes.data(), bytes.size());
    std::array<uint8_t, 32> result{};
    blake3_hasher_finalize(&hash, result.data(), result.size());
    return result;
}

std::string hex(std::span<const uint8_t> bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    for (const auto byte : bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
    }
    return result;
}

template<class Event>
std::string process_id(const Event& event) {
    return "proc:v1:" + event.host_boot_uuid + ":" + event.cgroup_uuid + ":" +
        std::to_string(event.birth_time_ns) + ":" + std::to_string(event.host_pid) + ":" +
        std::to_string(event.mnt_ns_id);
}

int refuse(const char* reason) {
    std::cerr << reason << '\n';
    return 2;
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 10) {
        return refuse("usage: d13_local_support SNAPSHOT CUT PARENT CHILD MARKER ENDPOINT PUBLIC_KEY FRAMES WINDOW_START");
    }
    Expected expected;
    uint64_t start{};
    if (!parse_cut(argv[2], expected.cut_boottime_ns) || !parse_cut(argv[9], start)) {
        return refuse("invalid BOOTTIME scope");
    }
    expected.parent_process_id = argv[3];
    expected.child_process_id = argv[4];
    expected.marker_path = argv[5];
    expected.socket_endpoint = argv[6];
    std::vector<uint8_t> snapshot;
    if (!read_snapshot(argv[1], snapshot) || inspect(snapshot, expected).code != "CONTENT_MATCH") {
        return refuse("actual snapshot does not contain the supplied witnessed target relations");
    }
    LocalSupportScope scope{expected.child_process_id, std::string(kHypothesis), start,
                            expected.cut_boottime_ns, digest(snapshot)};
    std::array<uint8_t, 32> key{};
    std::ifstream public_key(argv[7], std::ios::binary);
    if (!public_key.read(reinterpret_cast<char*>(key.data()), key.size()) || public_key.peek() != EOF) {
        return refuse("invalid enrolled public key bytes");
    }
    const auto key_digest = digest(key);
    const auto signer = hex(std::span(key_digest).first<16>());
    const ProtoDecoder::TrustedEvidenceKeys trusted{{signer, key}};
    std::ifstream frames(argv[8], std::ios::binary);
    std::array<LocalSupportItem, 2> items;
    bool file_seen = false;
    bool connect_seen = false;
    for (auto& item : items) {
        std::array<uint8_t, 4> prefix{};
        if (!frames.read(reinterpret_cast<char*>(prefix.data()), prefix.size())) {
            return refuse("missing selected frame");
        }
        uint32_t bytes = 0;
        for (size_t i = 0; i < prefix.size(); ++i) bytes |= uint32_t(prefix[i]) << (8 * i);
        if (bytes == 0 || bytes > ProtoDecoder::MAX_FRAME_SIZE) return refuse("invalid selected frame size");
        std::vector<uint8_t> frame(bytes);
        if (!frames.read(reinterpret_cast<char*>(frame.data()), frame.size())) return refuse("truncated frame");
        const auto verified = ProtoDecoder::parse_and_verify_evidence_object(frame.data(), frame.size(), trusted);
        if (!verified || verified->get().verified_signer_key_id != signer) return refuse("unverified original signer");
        const auto& parsed = verified->get();
        const auto bind = [&](const auto& event) {
            auto& evidence = item.observation;
            evidence.evidence_id = event.event_id;
            evidence.target_entity_id = process_id(event);
            evidence.occurred_at_ns = event.event_time_ns;
            evidence.host_identity = event.host_boot_uuid;
            // The retained run establishes one guest, observer, collector ring
            // and signer for the selected frame pair. We leave causal roots open.
            evidence.source_sensor_id = "d12-local-observer";
            evidence.upstream_input_id = "d12-local-observation-ring";
            evidence.administrative_domain_id = "owned-local-demo-guest";
            evidence.signing_key_id = signer;
            item.signed_body_digest = digest(frame);
        };
        if (parsed.file_payload && !file_seen && parsed.file_payload->file_path == expected.marker_path) {
            bind(*parsed.file_payload);
            file_seen = true;
        } else if (parsed.connect_payload && !connect_seen) {
            const auto& event = *parsed.connect_payload;
            const auto endpoint = "endpoint:net:" + event.remote_ip + ":" + std::to_string(event.remote_port);
            if (event.is_truncated || endpoint != expected.socket_endpoint) return refuse("different socket endpoint");
            bind(event);
            connect_seen = true;
        } else {
            return refuse("selected evidence does not establish the declared observation hypothesis");
        }
    }
    if (!file_seen || !connect_seen || frames.peek() != EOF) return refuse("invalid basis cardinality");
    const auto result = evaluate_local_support(scope, items);
    if (result.status != "SHARED_ORIGIN") return refuse(result.status.c_str());
    // All values besides numerics are fixed labels, canonical validated IDs
    // from the retained run or hexadecimal digests.
    std::cout << std::setprecision(17)
              << "{\"status\":\"SHARED_ORIGIN\",\"semantic_assurance\":\"DEPENDENT\","
              << "\"model\":\"T1-local-support-v1\",\"uncalibrated\":true,"
              << "\"basis_digest\":\"" << result.basis_digest << "\","
              << "\"graph_blake3\":\"" << hex(scope.graph_digest) << "\","
              << "\"hypothesis\":\"" << kHypothesis << "\","
              << "\"window_start_ns\":" << scope.window_start_ns << ",\"window_end_ns\":" << scope.window_end_ns
              << ",\"n_eff_info\":" << result.n_eff_info << ",\"n_eff_low\":" << result.n_eff_low
              << ",\"n_div_fail\":" << result.failure_diversity << ",\"conflict_mass\":" << result.conflict_mass
              << ",\"uncertainty\":" << result.uncertainty << ",\"authority\":false}\n";
}

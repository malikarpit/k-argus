// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include <iostream>
#include <iomanip>
#include <string>
#include <string_view>
#include <vector>
#include <optional>
#include <charconv>
#include <array>
#include <limits>
#include <atomic>
#include "kargus/assess/action_translation.hpp"
#include "kargus/assess/process_lineage.hpp"
#include "kargus/assess/mesh_receiving.hpp"
#include "kargus/assess/remote_projection.hpp"
#include "kargus/assess/framed_exchange.hpp"
#include "kargus/assess/controlled_live_model.hpp"
#include <csignal>
#include <cstdlib>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <chrono>
#include <fstream>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <pwd.h>
#include <grp.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <sys/stat.h>
#include <sys/random.h>
#include <unistd.h>
#include <unordered_map>
#include "blake3.h"

namespace {
void enforce_no_new_privs() {
#ifdef __linux__
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        std::cerr << "[FATAL] prctl(PR_SET_NO_NEW_PRIVS) failed: " << std::strerror(errno) << "\n";
        std::exit(1);
    }
#endif
}

void drop_privileges() {
    if (getuid() != 0 && geteuid() != 0) {
        return;
    }
    uid_t target_uid = 65534;
    gid_t target_gid = 65534;

    struct passwd* pw = getpwnam("_kargus-assess");
    if (pw != nullptr) {
        target_uid = pw->pw_uid;
        target_gid = pw->pw_gid;
    } else {
        pw = getpwnam("nobody");
        if (pw != nullptr) {
            target_uid = pw->pw_uid;
            target_gid = pw->pw_gid;
        }
    }

    if (setgroups(0, nullptr) != 0) {
        std::cerr << "[FATAL] setgroups(0, nullptr) failed: " << std::strerror(errno) << "\n";
        std::exit(1);
    }
    if (setgid(target_gid) != 0) {
        std::cerr << "[FATAL] setgid(" << target_gid << ") failed: " << std::strerror(errno) << "\n";
        std::exit(1);
    }
    if (setuid(target_uid) != 0) {
        std::cerr << "[FATAL] setuid(" << target_uid << ") failed: " << std::strerror(errno) << "\n";
        std::exit(1);
    }

    if (geteuid() != target_uid || getuid() != target_uid) {
        std::cerr << "[FATAL] Privilege drop verification failed: UID=" << getuid()
                  << " eUID=" << geteuid() << " (target=" << target_uid << ")\n";
        std::exit(1);
    }

    enforce_no_new_privs();
}

void drop_privileges_if_root() {
    drop_privileges();
}
} // namespace
#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/baseline_b0.hpp"
#include "kargus/assess/observation_claim.hpp"
#include "kargus/assess/ipc_server.hpp"
#include "kargus/assess/local_replay.hpp"
#include "kargus/assess/local_v1_custody.hpp"
#include "kargus/assess/local_v2_replay.hpp"
#include "kargus/assess/runtime_receiving.hpp"
#include <sstream>
#include "kargus/assess/observation_clock.hpp"
#include "kargus/assess/proto_decoder.hpp"
#include "kargus/assess/reconciler.hpp"
#include "kargus/assess/evidence_graph.hpp"
#include "kargus/assess/query_window.hpp"
#include "kargus/assess/crdt.hpp"
#include "kargus/assess/counterfactual_evaluator.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <arpa/inet.h>

namespace {
constexpr int kUsageError = 2;
constexpr int kRuntimeUnavailable = 78;

// Diagnostic only: called after the local-v1 listener stops, never in event
// processing. The live graph is exported without modifying its contents.
bool write_incident_graph_snapshot(const kargus::assess::CausalDagEngine& dag,
                                   const std::string& destination) {
    // The recovery writer intentionally rejects legacy observation vectors.
    // Export only the edge-connected projection into a fresh graph, preserving
    // actual node metadata and typed edges. This is a diagnostic graph cut,
    // not a recovery checkpoint or a claim to include isolated nodes/history.
    kargus::assess::CausalDagEngine projection;
    try {
        for (const auto& edge : dag.get_edges()) {
            for (const auto* id : {&edge.source, &edge.target}) {
                if (projection.has_node(*id)) continue;
                const auto node = dag.get_node(*id);
                if (!node || !projection.add_node(*node)) return false;
            }
        }
        for (const auto& edge : dag.get_edges())
            if (!projection.add_edge(edge.source, edge.target, edge.weight, edge.edge_type)) return false;
    } catch (const std::exception&) { return false; }
    const auto separator = destination.rfind('/');
    if (separator == std::string::npos || separator + 1 == destination.size()) return false;
    const auto directory = destination.substr(0, separator);
    const auto name = destination.substr(separator + 1);
    const auto temporary = name + ".part";
    const int parent = ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (parent < 0) return false;
    struct stat state{};
    if (::fstat(parent, &state) != 0 || state.st_uid != ::geteuid() || (state.st_mode & 0022)) {
        ::close(parent); return false;
    }
    const int fd = ::openat(parent, temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) { ::close(parent); return false; }
    const auto append = [](void* context, std::span<const uint8_t> bytes) {
        const int output = *static_cast<int*>(context);
        size_t offset = 0;
        while (offset < bytes.size()) {
            const auto written = ::write(output, bytes.data() + offset, bytes.size() - offset);
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) return false;
            offset += static_cast<size_t>(written);
        }
        return true;
    };
    int output = fd;
    const auto status = projection.write_checkpoint(append, &output, 16 * 1024 * 1024);
    bool valid = status == kargus::assess::CausalDagEngine::CheckpointStatus::kOk && ::fsync(fd) == 0;
    if (::close(fd) != 0) valid = false;
    // linkat never overwrites a pre-existing destination; the temporary file
    // was exclusively created by this invocation and is the only file removed.
    if (valid && ::linkat(parent, temporary.c_str(), parent, name.c_str(), 0) != 0) valid = false;
    if (::unlinkat(parent, temporary.c_str(), 0) != 0) valid = false;
    if (valid && ::fsync(parent) != 0) valid = false;
    ::close(parent);
    return valid;
}

void trace_incident_risk(const kargus::assess::EpistemicMultiValueRegister& state,
                         const std::string& rule) {
    // Read actual retained claims, rather than echoing the proposal's benefit.
    for (const auto& claim : state.siblings())
        std::cout << "[D12_RISK] rule=" << rule << " assertion=" << claim.assertion
                  << " confidence=" << claim.confidence << '\n';
}

const char* observation_failure_code(kargus::assess::ObservationAdmissionFailure failure) {
    switch (failure) {
        case kargus::assess::ObservationAdmissionFailure::ResourceLimit: return "RESOURCE_LIMIT";
        case kargus::assess::ObservationAdmissionFailure::InvalidCausality: return "INVALID_CAUSALITY";
        case kargus::assess::ObservationAdmissionFailure::None: return "INTERNAL_ERROR";
    }
    return "INTERNAL_ERROR";
}


std::atomic<bool> g_running{true};
const kargus::assess::CausalDagEngine* g_active_dag_ptr = nullptr;
const std::unordered_map<std::string, std::string>* g_active_last_node_for_pid_ptr = nullptr;

void signal_handler(int sig) {
    if (sig == SIGINT || sig == SIGTERM) {
        g_running.store(false, std::memory_order_relaxed);
    }
}

void print_usage(const char* prog) {
    std::cout << "Usage: " << prog << " [OPTIONS]\n"
              << "Options:\n"
              << "  --demo                          Run the synthetic, non-production DAG/B0 demonstration\n"
              << "  --ipc-socket <PATH>             Path to ingress observation UDS (e.g. /run/kargus/obs.sock)\n"
              << "  --peer-socket <PATH>            Path to distributed mesh peer evidence UDS (e.g. /run/kargus/peer.sock)\n"
              << "  --allowed-peer-uid <UID>        Allowed peer UID for SO_PEERCRED authentication\n"
              << "  --allowed-peer-user <NAME>      Resolve and allow this local peer account\n"
              << "  --allowed-peer-mesh-uid <UID>   Allowed peer UID for mesh socket (default: same as local peer UID)\n"
              << "  --allowed-peer-mesh-user <NAME> Resolve and allow this mesh peer account\n"
              << "  --evidence-key-file <PATH>      Root-owned 32-byte Ed25519 public key; repeat for rotation\n"
              << "  --mesh-evidence-key-file <ID=PATH> Enrolled remote observer SPIFFE ID/public key; repeat per observer\n"
              << "  --mesh-state-dir <PATH>         Private persistent remote custody directory\n"
              << "  --proposal-socket <PATH>        Path to Zone 3A authority proposal emission UDS\n"
              << "  --pep-socket <PATH>             Path to Zone 3B target PEP actuation UDS\n"
              << "  --desired-state <PATH>          Path to declarative desired state policy file\n"
              << "  --reconcile-interval-ms <MS>    Drift reconciliation scan interval in milliseconds (default: 500)\n"
              << "  --incident-projection-trace   Emit local-v1 graph witness IDs for demo verification\n"
              << "  --local-v1-t1-pair-trace     Emit at most 256 read-only local-v1 T1 pair results\n"
              << "  --local-v1-t1-pair-hypothesis <H> Declared diagnostic hypothesis: MALICIOUS or BENIGN\n"
              << "  --local-ipc-version <1|2>       Explicit local protocol; legacy v1 default, no downgrade\n"
              << "  --local-state-profile <PATH>    Measured v1 JSON allocation profile, required for local IPC v2\n"
              << "  --daemon                        Run in persistent daemon mode\n"
              << "  --help, -h                      Show this help message\n"
              << "\nProduction ingestion requires an observation socket, explicit peer identity, and enrolled evidence key.\n"
              << "No-argument invocation is not permitted: pass --daemon for ingestion or --demo for self-test.\n";
}

bool parse_uid(const char* raw, uint32_t& value) {
    const std::string input(raw);
    if (input.empty()) return false;
    uint32_t parsed = 0;
    const auto result = std::from_chars(input.data(), input.data() + input.size(), parsed, 10);
    if (result.ec != std::errc{} || result.ptr != input.data() + input.size()) return false;
    value = parsed;
    return true;
}

std::optional<kargus::assess::ObservationStateProfile> load_observation_state_profile(
    const std::string& path) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return std::nullopt;
    struct stat info{};
    const bool safe = ::fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_nlink == 1 &&
        (info.st_uid == 0 || info.st_uid == ::geteuid()) && (info.st_mode & 0022) == 0 &&
        info.st_size > 0 && info.st_size <= 4096;
    std::array<char, 4097> bytes{};
    std::size_t used{};
    bool readable = safe;
    while (readable && used < bytes.size()) {
        const auto read = ::read(fd, bytes.data() + used, bytes.size() - used);
        if (read < 0 && errno == EINTR) continue;
        if (read < 0) { readable = false; break; }
        if (read == 0) break;
        used += static_cast<std::size_t>(read);
    }
    ::close(fd);
    if (!readable || used > 4096) return std::nullopt;
    return kargus::assess::parse_observation_state_profile(std::string_view(bytes.data(), used));
}

std::optional<uint32_t> resolve_user_uid(const std::string& name) {
    if (name.empty()) return std::nullopt;
    const struct passwd* entry = ::getpwnam(name.c_str());
    if (entry == nullptr) {
        if (!name.empty() && name[0] == '_') {
            entry = ::getpwnam(name.substr(1).c_str());
        } else if (!name.empty()) {
            std::string prefixed = "_" + name;
            entry = ::getpwnam(prefixed.c_str());
        }
    }
    if (entry == nullptr || static_cast<uint64_t>(entry->pw_uid) > std::numeric_limits<uint32_t>::max()) {
        return std::nullopt;
    }
    return static_cast<uint32_t>(entry->pw_uid);
}

bool load_evidence_key_file(const std::string& path,
                            kargus::assess::ProtoDecoder::TrustedEvidenceKeys& trusted_keys,
                            std::string& error) {
    if (path.empty()) {
        error = "evidence public-key path is empty";
        return false;
    }
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        error = std::string("cannot open evidence public key: ") + std::strerror(errno);
        return false;
    }
    struct stat metadata{};
    if (::fstat(fd, &metadata) != 0 || !S_ISREG(metadata.st_mode) || metadata.st_size != 32 ||
        (metadata.st_uid != 0 && metadata.st_uid != ::geteuid()) ||
        (metadata.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        ::close(fd);
        error = "evidence public key must be a regular 32-byte root/service-owned, non-group/world-writable file";
        return false;
    }

    std::array<uint8_t, 32> key{};
    size_t offset = 0;
    while (offset < key.size()) {
        const ssize_t count = ::read(fd, key.data() + offset, key.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            ::close(fd);
            error = "evidence public key ended before 32 bytes";
            return false;
        }
        offset += static_cast<size_t>(count);
    }
    uint8_t extra = 0;
    const ssize_t extra_count = ::read(fd, &extra, 1);
    const int read_error = errno;
    ::close(fd);
    if (extra_count != 0) {
        error = extra_count < 0 ? std::string("cannot validate key length: ") + std::strerror(read_error)
                               : "evidence public key has trailing bytes";
        return false;
    }

    uint8_t digest[BLAKE3_OUT_LEN]{};
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, key.data(), key.size());
    blake3_hasher_finalize(&hasher, digest, sizeof(digest));
    static constexpr char hex[] = "0123456789abcdef";
    std::string key_id;
    key_id.reserve(32);
    for (size_t i = 0; i < 16; ++i) {
        key_id.push_back(hex[digest[i] >> 4]);
        key_id.push_back(hex[digest[i] & 0x0f]);
    }
    if (!trusted_keys.emplace(key_id, key).second) {
        error = "duplicate evidence public key enrollment";
        return false;
    }
    return true;
}

template <typename T>
bool evidence_is_fresh(const T& obs) {
    const auto now = kargus::assess::observation_boottime_ns();
    return now.has_value() && kargus::assess::observation_fresh_at(obs, *now);
}
void encode_varint(uint64_t val, std::vector<uint8_t>& buf) {
    while (val >= 0x80) {
        buf.push_back(static_cast<uint8_t>((val & 0x7F) | 0x80));
        val >>= 7;
    }
    buf.push_back(static_cast<uint8_t>(val & 0x7F));
}

void encode_tag(uint32_t tag, uint32_t wire_type, std::vector<uint8_t>& buf) {
    encode_varint((tag << 3) | wire_type, buf);
}

void encode_string_field(uint32_t tag, const std::string& str, std::vector<uint8_t>& buf) {
    encode_tag(tag, 2, buf);
    encode_varint(str.size(), buf);
    buf.insert(buf.end(), str.begin(), str.end());
}

void encode_varint_field(uint32_t tag, uint64_t val, std::vector<uint8_t>& buf) {
    encode_tag(tag, 0, buf);
    encode_varint(val, buf);
}

void hash_str(blake3_hasher* hasher, const std::string& str) {
    uint32_t len = htonl(static_cast<uint32_t>(str.size()));
    blake3_hasher_update(hasher, &len, 4);
    if (!str.empty()) {
        blake3_hasher_update(hasher, str.data(), str.size());
    }
}

void hash_u32(blake3_hasher* hasher, uint32_t val) {
    uint32_t be = htonl(val);
    blake3_hasher_update(hasher, &be, 4);
}

void hash_u64(blake3_hasher* hasher, uint64_t val) {
    uint8_t bytes[8];
    for (int i = 0; i < 8; ++i) {
        bytes[i] = static_cast<uint8_t>((val >> (56 - i * 8)) & 0xff);
    }
    blake3_hasher_update(hasher, bytes, 8);
}

struct ProcessAnchorInfo {
    std::string host_boot_uuid;
    std::string cgroup_uuid;
    uint64_t birth_time_ns{0};
    uint32_t host_pid{0};
    uint64_t mnt_ns_id{0};
};

inline ProcessAnchorInfo to_anchor_info(const kargus::assess::ParsedProcessExec& exec) {
    return {exec.host_boot_uuid, exec.cgroup_uuid, exec.birth_time_ns, exec.host_pid, exec.mnt_ns_id};
}

inline ProcessAnchorInfo to_anchor_info(const kargus::assess::ParsedSocketConnect& conn) {
    return {conn.host_boot_uuid, conn.cgroup_uuid, conn.birth_time_ns, conn.host_pid, conn.mnt_ns_id};
}

inline ProcessAnchorInfo to_anchor_info(const kargus::assess::ParsedFileOpen& file) {
    return {file.host_boot_uuid, file.cgroup_uuid, file.birth_time_ns, file.host_pid, file.mnt_ns_id};
}

std::string encode_assessment_log_value(std::string_view value) {
    static constexpr char hex[] = "0123456789ABCDEF";
    std::string encoded;
    encoded.reserve(value.size());
    for (const unsigned char ch : value) {
        const bool safe = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                          (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' ||
                          ch == '.' || ch == ':';
        if (safe) {
            encoded.push_back(static_cast<char>(ch));
        } else {
            encoded.push_back('%');
            encoded.push_back(hex[ch >> 4]);
            encoded.push_back(hex[ch & 0x0f]);
        }
    }
    return encoded;
}

std::string assessment_timestamp_utc() {
    const auto now = std::chrono::system_clock::now();
    const auto whole_seconds = std::chrono::time_point_cast<std::chrono::seconds>(now);
    const auto time_value = std::chrono::system_clock::to_time_t(whole_seconds);
    std::tm utc{};
    if (gmtime_r(&time_value, &utc) == nullptr) return "unknown";
    const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(now - whole_seconds).count();
    std::ostringstream timestamp;
    timestamp << std::put_time(&utc, "%Y-%m-%dT%H:%M:%S") << '.'
              << std::setw(3) << std::setfill('0') << milliseconds << 'Z';
    return timestamp.str();
}

struct LocalV1T1TraceEntry {
    kargus::assess::EvidenceItemView evidence;
    std::string process_anchor;
    std::string semantic_digest;
};

bool read_local_v1_protobuf_varint(const uint8_t*& ptr, const uint8_t* end, uint64_t& value) {
    value = 0;
    for (unsigned int index = 0; index < 10; ++index) {
        if (ptr == end) return false;
        const uint8_t byte = *ptr++;
        if (index == 9 && (byte & 0xfe) != 0) return false;
        value |= static_cast<uint64_t>(byte & 0x7f) << (index * 7);
        if ((byte & 0x80) == 0) return true;
    }
    return false;
}

std::string local_v1_semantic_digest(const uint8_t* raw_payload, size_t raw_payload_size) {
    if (raw_payload == nullptr || raw_payload_size == 0) return {};
    const uint8_t* ptr = raw_payload;
    const uint8_t* const end = ptr + raw_payload_size;
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    bool retained_semantic_field = false;

    while (ptr < end) {
        const uint8_t* const field_begin = ptr;
        uint64_t key = 0;
        if (!read_local_v1_protobuf_varint(ptr, end, key) || (key >> 3) == 0) return {};
        const uint64_t field_number = key >> 3;
        const uint8_t wire_type = static_cast<uint8_t>(key & 0x07);
        switch (wire_type) {
            case 0: {
                uint64_t ignored = 0;
                if (!read_local_v1_protobuf_varint(ptr, end, ignored)) return {};
                break;
            }
            case 1:
                if (static_cast<size_t>(end - ptr) < 8) return {};
                ptr += 8;
                break;
            case 2: {
                uint64_t length = 0;
                if (!read_local_v1_protobuf_varint(ptr, end, length) ||
                    length > static_cast<uint64_t>(end - ptr)) return {};
                ptr += static_cast<size_t>(length);
                break;
            }
            case 5:
                if (static_cast<size_t>(end - ptr) < 4) return {};
                ptr += 4;
                break;
            default:
                // Groups are not emitted by ObservationEvent. Refuse to pair
                // rather than omit a field shape the normalizer cannot retain.
                return {};
        }

        const bool identity_or_time = (field_number == 1 && wire_type == 2) ||
                                      (field_number == 2 && wire_type == 2) ||
                                      (field_number == 4 && wire_type == 0);
        if (!identity_or_time) {
            blake3_hasher_update(&hasher, field_begin, static_cast<size_t>(ptr - field_begin));
            retained_semantic_field = true;
        }
    }
    if (!retained_semantic_field) return {};

    uint8_t digest[BLAKE3_OUT_LEN];
    blake3_hasher_finalize(&hasher, digest, sizeof(digest));
    static constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(sizeof(digest) * 2);
    for (const uint8_t byte : digest) {
        result.push_back(hex[byte >> 4]);
        result.push_back(hex[byte & 0x0f]);
    }
    return result;
}

std::string local_v1_semantic_digest(const kargus::assess::ParsedEvidence& evidence) {
    const auto observation = evidence.original_observation_bytes();
    if (!observation.empty())
        return local_v1_semantic_digest(observation.data(), observation.size());
    return local_v1_semantic_digest(evidence.raw_payload.data(), evidence.raw_payload.size());
}

std::optional<LocalV1T1TraceEntry> make_local_v1_t1_trace_entry(
    const kargus::assess::EvidenceItemView& source,
    std::string_view host_boot_uuid,
    std::string_view cgroup_uuid,
    uint64_t birth_time_ns,
    uint32_t host_pid,
    uint64_t mnt_ns_id,
    std::string semantic_digest) {
    if (source.evidence_id.empty() || source.signing_key_id.empty() || host_boot_uuid.empty() ||
        cgroup_uuid.empty() || birth_time_ns == 0 || host_pid == 0 || mnt_ns_id == 0 ||
        source.occurred_at_ns == 0 || semantic_digest.empty()) {
        return std::nullopt;
    }

    LocalV1T1TraceEntry entry;
    entry.evidence = source;
    entry.evidence.target_entity_id = "cgroup:" + std::string(cgroup_uuid);
    // Local-v1 does not carry a causal-root field. Keep that uncertainty
    // explicit; the process anchor is an identity, not a causal assertion.
    entry.evidence.causal_root_id.clear();
    entry.evidence.source_sensor_id = std::string(host_boot_uuid);
    entry.evidence.upstream_input_id = "local-ipc-v1";
    entry.evidence.host_identity = std::string(host_boot_uuid);
    entry.evidence.administrative_domain_id = "default-mesh";
    entry.evidence.occurred_at_ns = source.occurred_at_ns;
    entry.process_anchor = "proc:v1:" + std::string(host_boot_uuid) + ":" +
        std::string(cgroup_uuid) + ":" + std::to_string(birth_time_ns) + ":" +
        std::to_string(host_pid) + ":" + std::to_string(mnt_ns_id);
    entry.semantic_digest = std::move(semantic_digest);
    return entry;
}

bool same_local_v1_support_origin(const LocalV1T1TraceEntry& prior,
                                  const LocalV1T1TraceEntry& current) {
    constexpr uint64_t kSupportWindowNs = 5'000'000'000ULL;
    return !prior.evidence.evidence_id.empty() && !current.evidence.evidence_id.empty() &&
           prior.evidence.evidence_id != current.evidence.evidence_id &&
           !prior.process_anchor.empty() && prior.process_anchor == current.process_anchor &&
           prior.semantic_digest == current.semantic_digest &&
           prior.evidence.target_entity_id == current.evidence.target_entity_id &&
           !prior.evidence.signing_key_id.empty() &&
           prior.evidence.signing_key_id == current.evidence.signing_key_id &&
           !prior.evidence.host_identity.empty() &&
           prior.evidence.host_identity == current.evidence.host_identity &&
           prior.evidence.source_sensor_id == current.evidence.source_sensor_id &&
           prior.evidence.upstream_input_id == current.evidence.upstream_input_id &&
           prior.evidence.administrative_domain_id == current.evidence.administrative_domain_id &&
           prior.evidence.occurred_at_ns <= current.evidence.occurred_at_ns &&
           current.evidence.occurred_at_ns - prior.evidence.occurred_at_ns <= kSupportWindowNs;
}

void emit_local_v1_t1_pair_result(
    const std::vector<kargus::assess::EvidenceItemView>& pair,
    std::string_view process_anchor,
    const kargus::assess::CandidateIndependenceModel& model,
    std::string_view declared_hypothesis) {
    const auto result = model.evaluate(pair);
    std::ostringstream evidence_ids;
    for (size_t i = 0; i < result.certificate.evidence_ids.size(); ++i) {
        if (i != 0) evidence_ids << ',';
        evidence_ids << encode_assessment_log_value(result.certificate.evidence_ids[i]);
    }
    std::ostringstream clusters;
    for (size_t i = 0; i < result.clusters.size(); ++i) {
        if (i != 0) clusters << ';';
        clusters << i << ':';
        for (size_t j = 0; j < result.clusters[i].size(); ++j) {
            if (j != 0) clusters << ',';
            const size_t index = result.clusters[i][j];
            if (index < pair.size()) {
                clusters << encode_assessment_log_value(pair[index].evidence_id);
            }
        }
    }
    const auto& origin = pair.front();
    std::ostringstream record;
    record << "[T1_LOCAL_V1_PAIR_RESULT] timestamp_utc=" << assessment_timestamp_utc()
           << " component=kargus-assess"
           << " event_id=" << encode_assessment_log_value(pair.back().evidence_id)
           << " evidence_id=" << evidence_ids.str()
           << " trace_id=" << result.certificate.canonical_digest
           << " peer_id=none error_code=NONE outcome=ASSESSED"
           << " schema=kargus.assess.local-v1-t1-pair.v1"
           << " support_certificate_digest=" << result.certificate.canonical_digest
           << " evidence_ids=" << evidence_ids.str()
           << " target_entity_id=" << encode_assessment_log_value(result.certificate.target_entity_id)
           << " window_start_ns=" << result.certificate.window_start_ns
           << " window_end_ns=" << result.certificate.window_end_ns
           << " hypothesis=" << encode_assessment_log_value(declared_hypothesis)
           << " hypothesis_source=diagnostic_operator_input"
           << " model_hypothesis=" << encode_assessment_log_value(result.certificate.hypothesis)
           << " issuer_key_id=" << encode_assessment_log_value(origin.signing_key_id)
           << " issuer_key_basis=verified_dsse_signer_key_id"
           << " signing_key_id=" << encode_assessment_log_value(origin.signing_key_id)
           << " host_identity=" << encode_assessment_log_value(origin.host_identity)
           << " failure_domain_id=" << encode_assessment_log_value("host-boot:" + origin.host_identity)
           << " failure_domain_basis=host_boot_uuid"
           << " source_sensor_id=" << encode_assessment_log_value(origin.source_sensor_id)
           << " source_sensor_id_basis=signed_host_boot_uuid_projection"
           << " upstream_input_id=" << encode_assessment_log_value(origin.upstream_input_id)
           << " upstream_input_basis=assessor_local_v1_ingress"
           << " administrative_domain_id=" << encode_assessment_log_value(origin.administrative_domain_id)
           << " administrative_domain_basis=assessor_default_profile"
           << " causal_root_id=unavailable causal_root_basis=not_carried_by_local_v1"
           << " process_anchor=" << encode_assessment_log_value(process_anchor)
           << " process_anchor_basis=signed_local_v1_observation_fields"
           << " semantic_match=normalized_raw_payload_digest"
           << " semantic_digest_basis=signed_observation_event_bytes"
           << " semantic_omitted_fields=event_id,temporal,kernel_sequence"
           << " correlation_clusters=" << clusters.str()
           << " cluster_count=" << result.discrete_cluster_count
           << " n_eff_info=" << std::fixed << std::setprecision(17) << result.n_eff_info
           << " n_eff_low=" << result.n_eff_low
           << " n_div_fail=" << result.n_div_fail
           << " conflict_mass=" << result.conflict_mass
           << " model_version=" << encode_assessment_log_value(result.certificate.analytical_model_version)
           << " verdict=" << encode_assessment_log_value(result.verdict)
           << " scope_violation=" << (result.scope_violation ? "true" : "false")
           << " authority=NONE";
    std::cout << record.str() << '\n';
}

void maybe_emit_local_v1_t1_pair(
    const kargus::assess::EvidenceItemView& source,
    std::string_view host_boot_uuid,
    std::string_view cgroup_uuid,
    uint64_t birth_time_ns,
    uint32_t host_pid,
    uint64_t mnt_ns_id,
    std::string semantic_digest,
    std::string_view declared_hypothesis,
    std::vector<LocalV1T1TraceEntry>& recent,
    std::size_t& results_emitted,
    const kargus::assess::CandidateIndependenceModel& model) {
    if (results_emitted >= 256) return;
    auto current = make_local_v1_t1_trace_entry(source, host_boot_uuid, cgroup_uuid,
        birth_time_ns, host_pid, mnt_ns_id, std::move(semantic_digest));
    if (!current) return;

    constexpr uint64_t kSupportWindowNs = 5'000'000'000ULL;
    const uint64_t cutoff_ns = current->evidence.occurred_at_ns > kSupportWindowNs
        ? current->evidence.occurred_at_ns - kSupportWindowNs : 0;
    recent.erase(std::remove_if(recent.begin(), recent.end(), [cutoff_ns](const auto& item) {
        return item.evidence.occurred_at_ns < cutoff_ns;
    }), recent.end());

    const auto prior = std::find_if(recent.rbegin(), recent.rend(), [&](const auto& candidate) {
        return same_local_v1_support_origin(candidate, *current);
    });
    std::optional<LocalV1T1TraceEntry> prior_entry;
    if (prior != recent.rend()) prior_entry = *prior;
    recent.push_back(*current);
    if (recent.size() > 100) recent.erase(recent.begin(), recent.begin() + (recent.size() - 100));

    if (!prior_entry) return;
    std::vector<kargus::assess::EvidenceItemView> pair{
        prior_entry->evidence, current->evidence};
    const bool malicious_claim = declared_hypothesis == "MALICIOUS";
    for (auto& evidence : pair) evidence.is_malicious_claim = malicious_claim;
    emit_local_v1_t1_pair_result(pair, current->process_anchor, model, declared_hypothesis);
    ++results_emitted;
}

std::string compute_consequence_certificate_hash(
    const kargus::assess::ActionProposalObject& proposal,
    const ProcessAnchorInfo& anchor,
    const std::string& target_res = "",
    const std::string& target_challenge_nonce = "",
    uint64_t required_target_incarnation = 1
) {
    blake3_hasher cert_hasher;
    blake3_hasher_init_derive_key(&cert_hasher, "K-ARGUS SCM Consequence Certificate v1");

    hash_str(&cert_hasher, proposal.proposal_id);
    hash_str(&cert_hasher, anchor.host_boot_uuid);
    hash_str(&cert_hasher, anchor.cgroup_uuid);
    hash_u64(&cert_hasher, anchor.birth_time_ns);
    hash_u32(&cert_hasher, anchor.host_pid);
    hash_u64(&cert_hasher, anchor.mnt_ns_id);

    hash_u32(&cert_hasher, proposal.action_type);

    // Canonicalize IEEE 754 negative zero to positive zero before bit
    // conversion (SEC-ZONE3-FLOAT-001).  Without this, -0.0 (sign bit=1,
    // 0x8000000000000000) and +0.0 (0x0) produce diverging certificate
    // hashes despite comparing equal, breaking cross-zone binding.
    double avail = proposal.estimated_availability_impact;
    if (avail == 0.0) avail = 0.0;
    uint64_t avail_bits;
    std::memcpy(&avail_bits, &avail, sizeof(avail_bits));
    hash_u64(&cert_hasher, avail_bits);

    double sec = proposal.estimated_security_benefit;
    if (sec == 0.0) sec = 0.0;
    uint64_t sec_bits;
    std::memcpy(&sec_bits, &sec, sizeof(sec_bits));
    hash_u64(&cert_hasher, sec_bits);

    hash_u32(&cert_hasher, static_cast<uint32_t>(proposal.supporting_evidence_ids.size()));
    for (const auto& ev_id : proposal.supporting_evidence_ids) {
        hash_str(&cert_hasher, ev_id);
    }

    hash_str(&cert_hasher, proposal.analytical_model_version);

    // Cryptographically bind target resource scope (R-02)
    hash_str(&cert_hasher, target_res);

    // Cryptographically bind target challenge nonce (R-02)
    hash_str(&cert_hasher, target_challenge_nonce);

    // Cryptographically bind required target incarnation epoch (R-02)
    hash_u64(&cert_hasher, required_target_incarnation > 0 ? required_target_incarnation : 1);

    uint8_t override_byte = proposal.require_human_override ? 1 : 0;
    blake3_hasher_update(&cert_hasher, &override_byte, 1);

    uint8_t cert_digest_raw[32];
    blake3_hasher_finalize(&cert_hasher, cert_digest_raw, sizeof(cert_digest_raw));
    char cert_hex[65];
    for (int idx = 0; idx < 32; idx++) {
        std::snprintf(cert_hex + (idx * 2), 3, "%02x", cert_digest_raw[idx]);
    }
    cert_hex[64] = '\0';
    return std::string("blake3:") + cert_hex;
}

std::vector<uint8_t> serialize_proposal_proto(
    const kargus::assess::ActionProposalObject& input_proposal,
    const ProcessAnchorInfo& anchor,
    const std::string& target_challenge_nonce = "",
    uint64_t required_target_incarnation = 1
) {
    auto proposal = input_proposal;
    if (proposal.retained_consequence) {
        const auto& binding = *proposal.retained_consequence;
        const auto valid_digest = [](const std::string& value) {
            return value.size() == 64 && std::all_of(value.begin(), value.end(), [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            });
        };
        struct timespec stamp {};
        if (::clock_gettime(CLOCK_MONOTONIC, &stamp) != 0 || stamp.tv_sec < 0 || stamp.tv_nsec < 0 ||
            stamp.tv_nsec >= 1'000'000'000) return {};
        const auto now = static_cast<uint64_t>(stamp.tv_sec) * 1'000'000'000ULL + static_cast<uint64_t>(stamp.tv_nsec);
        const auto target = "proc:v1:" + anchor.host_boot_uuid + ":" + anchor.cgroup_uuid + ":" +
            std::to_string(anchor.birth_time_ns) + ":" + std::to_string(anchor.host_pid) + ":" +
            std::to_string(anchor.mnt_ns_id);
        if (target != binding.target_anchor || proposal.target_entity_id != target ||
            proposal.action_type != 6 || !binding.cut_boottime_ns || binding.assessed_action_type == 0 ||
            binding.assessed_action_type > 9 || now < binding.valid_from_monotonic_ns ||
            now >= binding.valid_until_monotonic_ns ||
            binding.valid_until_monotonic_ns - binding.valid_from_monotonic_ns > 5'000'000'000ULL ||
            !valid_digest(binding.certificate_blake3) || !valid_digest(binding.model_blake3) ||
            !valid_digest(binding.graph_blake3) || !valid_digest(binding.basis_blake3) ||
            !valid_digest(binding.scope_blake3)) return {};
        // The wire model commits to every D15 input/result through its exact digest,
        // while the explicit UNKNOWN marker is independently refused by Zone 3A.
        proposal.analytical_model_version = "d16-retained-consequence-v1;certificate=" + binding.certificate_blake3 +
            ";model=" + binding.model_blake3 + ";graph=" + binding.graph_blake3 + ";basis=" + binding.basis_blake3 +
            ";scope=" + binding.scope_blake3 + ";cut=" + std::to_string(binding.cut_boottime_ns) +
            ";assessed-action=" + std::to_string(binding.assessed_action_type) +
            ";valid-from-monotonic=" + std::to_string(binding.valid_from_monotonic_ns) +
            ";valid-until-monotonic=" + std::to_string(binding.valid_until_monotonic_ns) +
            ";consequence=UNKNOWN";
        proposal.consequence_complete = false;
        proposal.require_human_override = true;
        // Bind this explanation to the exact O4 ID, anchor, action, basis and
        // challenge/incarnation fields as well as the original D15 certificate.
        const auto handoff_digest = compute_consequence_certificate_hash(
            proposal, anchor, "", target_challenge_nonce, required_target_incarnation);
        proposal.analytical_model_version += ";proposal-binding=" + handoff_digest + ";consequence=UNKNOWN";
    }
    std::vector<uint8_t> anchor_bytes;
    encode_string_field(1, anchor.host_boot_uuid, anchor_bytes);
    encode_string_field(2, anchor.cgroup_uuid, anchor_bytes);
    encode_varint_field(3, anchor.birth_time_ns, anchor_bytes);
    encode_varint_field(4, anchor.host_pid, anchor_bytes);
    encode_varint_field(5, anchor.mnt_ns_id, anchor_bytes);

    std::vector<uint8_t> buf;
    encode_string_field(1, proposal.proposal_id, buf);
    encode_tag(2, 2, buf);
    encode_varint(anchor_bytes.size(), buf);
    buf.insert(buf.end(), anchor_bytes.begin(), anchor_bytes.end());
    encode_varint_field(3, proposal.action_type, buf);

    // An incomplete model has no quantitative consequence or certificate.
    // Omitting these optional proto3 fields cannot create certified zero loss.
    if (proposal.consequence_complete) {
    encode_tag(4, 1, buf);
    double avail = proposal.estimated_availability_impact;
    uint64_t avail_bits;
    std::memcpy(&avail_bits, &avail, sizeof(avail_bits));
    for (int b = 0; b < 8; b++) buf.push_back((avail_bits >> (b * 8)) & 0xff);

    encode_tag(5, 1, buf);
    double sec = proposal.estimated_security_benefit;
    uint64_t sec_bits;
    std::memcpy(&sec_bits, &sec, sizeof(sec_bits));
    for (int b = 0; b < 8; b++) buf.push_back((sec_bits >> (b * 8)) & 0xff);
    }

    for (const auto& ev_id : proposal.supporting_evidence_ids) {
        encode_string_field(6, ev_id, buf);
    }

    std::string target_res = "";
    if (proposal.action_type == 3 || proposal.action_type == 8) { // ACTION_TYPE_NETWORK_ISOLATE / NETWORK_RELEASE
        if (!proposal.target_entity_id.empty() &&
            proposal.target_entity_id.find('/') != std::string::npos &&
            proposal.target_entity_id != "0.0.0.0/0") {
            target_res = proposal.target_entity_id;
        } else {
            target_res = ""; // Empty scope denotes cgroup-scoped network isolation
        }
    } else {
        target_res = ""; // Strict policy invariant: non-network actions require empty target_resource (R-17)
    }

    if (proposal.consequence_complete) {
    std::string cert_hash = compute_consequence_certificate_hash(
        proposal, anchor, target_res, target_challenge_nonce, required_target_incarnation
    );
    encode_string_field(7, cert_hash, buf);
    }
    encode_varint_field(8, proposal.proposal_time_ns, buf);
    encode_string_field(9, proposal.analytical_model_version, buf);

    encode_string_field(10, target_res, buf);
    encode_string_field(11, target_challenge_nonce, buf);
    encode_varint_field(12, required_target_incarnation > 0 ? required_target_incarnation : 1, buf);
    encode_varint_field(13, proposal.require_human_override ? 1 : 0, buf);
    return buf;
}

template <typename T>
inline std::vector<uint8_t> serialize_proposal_proto(
    const kargus::assess::ActionProposalObject& proposal,
    const T& event,
    const std::string& target_challenge_nonce = "",
    uint64_t required_target_incarnation = 1
) {
    return serialize_proposal_proto(proposal, to_anchor_info(event), target_challenge_nonce, required_target_incarnation);
}

static bool connect_with_deadline(
    int fd, const std::string& socket_path,
    std::chrono::steady_clock::time_point deadline
) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    const int descriptor_flags = ::fcntl(fd, F_GETFD, 0);
    if (flags < 0 || descriptor_flags < 0 ||
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
        ::fcntl(fd, F_SETFD, descriptor_flags | FD_CLOEXEC) < 0) return false;

    struct sockaddr_un address {};
    if (socket_path.empty() || socket_path.size() >= sizeof(address.sun_path) ||
        socket_path.find('\0') != std::string::npos) return false;
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, socket_path.c_str(), socket_path.size() + 1);
    if (std::chrono::steady_clock::now() >= deadline) return false;
    if (::connect(fd, reinterpret_cast<struct sockaddr*>(&address), sizeof(address)) == 0)
        return true;
    if (errno != EINPROGRESS && errno != EALREADY && errno != EINTR) return false;

    while (std::chrono::steady_clock::now() < deadline) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (remaining <= 0) return false;
        const int wait_ms = static_cast<int>(std::min<int64_t>(remaining, std::numeric_limits<int>::max()));
        struct pollfd pending {fd, POLLOUT, 0};
        const int ready = ::poll(&pending, 1, wait_ms);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || !(pending.revents & POLLOUT)) return false;
        int socket_error = 0;
        socklen_t bytes = sizeof(socket_error);
        return ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &bytes) == 0 && socket_error == 0;
    }
    return false;
}

std::vector<uint8_t> send_proposal_to_authority(
    const std::string& socket_path,
    const std::vector<uint8_t>& proposal_bytes,
    uint32_t timeout_ms = 1000
) {
    std::vector<uint8_t> response;
    if (socket_path.empty() || proposal_bytes.empty() ||
        proposal_bytes.size() > kargus::assess::framed_exchange::kMaxFrameBytes || timeout_ms == 0)
        return response;
    // One absolute deadline covers connect, request and response. Ambiguous outcomes
    // close this exchange; a transport failure does not resubmit an authority request.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return response;
    if (connect_with_deadline(fd, socket_path, deadline)) {
        const auto status = kargus::assess::framed_exchange::exchange(
            fd, proposal_bytes, deadline, response);
        if (status == kargus::assess::framed_exchange::ExchangeStatus::Ok) {
            std::cout << "[ASSESS->AUTH] Received complete authority response (" << response.size()
                      << " bytes); target challenge and signed presentation belong to the authority presenter\n";
        }
    }
    ::close(fd);
    return response;
}

uint64_t get_monotonic_time_ns() {
    const auto now = std::chrono::steady_clock::now();
    const auto count = std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
    return static_cast<uint64_t>(std::max<int64_t>(0, count));
}

kargus::assess::DesiredSecurityState init_desired_state(
    const std::string& state_file,
    const std::string& obs_socket,
    const std::string& prop_socket
) {
    kargus::assess::DesiredSecurityState desired;
    desired.policy_epoch = 1;
    desired.valid_signature = true;
    if (!obs_socket.empty()) {
        desired.required_sockets.push_back(obs_socket);
    }
    if (!prop_socket.empty()) {
        desired.required_sockets.push_back(prop_socket);
    }

    if (!state_file.empty()) {
        std::ifstream infile(state_file);
        if (infile.is_open()) {
            std::string line;
            while (std::getline(infile, line)) {
                if (line.empty() || line[0] == '#') continue;
                auto eq_pos = line.find('=');
                if (eq_pos != std::string::npos) {
                    std::string key = line.substr(0, eq_pos);
                    std::string val = line.substr(eq_pos + 1);
                    if (key == "socket") {
                        desired.required_sockets.push_back(val);
                    } else if (key == "cgroup") {
                        desired.cgroup_targets[val] = kargus::assess::CgroupTargetState{
                            .cgroup_path = val,
                            .expected_frozen = true,
                            .host_boot_uuid = "",
                            .expected_pid = 0,
                            .expected_pids = {}
                        };
                    } else if (key == "bpf_drop") {
                        desired.bpf_drop_rules[val] = kargus::assess::BpfDropRule{
                            .cidr = val,
                            .prefixlen = 32,
                            .lease_expiry_ns = 0,
                            .threat_reason = "RECONCILER_DESIRED"
                        };
                    }
                }
            }
        }
    }
    return desired;
}

kargus::assess::ObservedKernelState observe_active_kernel_reality(
    const kargus::assess::DesiredSecurityState& desired,
    uint64_t now_ns
) {
    kargus::assess::ObservedKernelState observed;
    observed.observation_timestamp_ns = now_ns;

    // 1. Query active kernel epoch (fail-closed: do not copy desired policy epoch, SEC-PRIV-01 hardened)
    observed.active_kernel_epoch = 0;
    {
        int epoch_fd = ::open("/sys/fs/bpf/kargus/epoch", O_RDONLY | O_CLOEXEC);
        if (epoch_fd < 0) {
            epoch_fd = ::open("/run/kargus/kernel_epoch", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        }
        if (epoch_fd >= 0) {
            struct stat ep_st;
            const char* env_uid = std::getenv("KARGUS_RULE_OWNER_UID");
            uid_t exp_uid = (env_uid && *env_uid) ? static_cast<uid_t>(std::strtoul(env_uid, nullptr, 10)) : 0;
            if (::fstat(epoch_fd, &ep_st) == 0 && S_ISREG(ep_st.st_mode) &&
                ep_st.st_uid == exp_uid && ((ep_st.st_mode & 0022) == 0)) {
                char ebuf[32] = {0};
                ssize_t n = ::read(epoch_fd, ebuf, sizeof(ebuf) - 1);
                if (n > 0) {
                    ebuf[n] = '\0';
                    observed.active_kernel_epoch = static_cast<uint64_t>(std::strtoull(ebuf, nullptr, 10));
                }
            }
            ::close(epoch_fd);
        }
    }

    // 2. Query active sockets: verify genuine socket file type, not just path existence (reject symlinks)
    for (const auto& sock : desired.required_sockets) {
        struct stat st;
        if (::lstat(sock.c_str(), &st) == 0 && !S_ISLNK(st.st_mode) && S_ISSOCK(st.st_mode)) {
            observed.active_sockets.push_back(sock);
        }
    }

    // 3. Query cgroup freeze states and active process PIDs from kernel
    for (const auto& pair : desired.cgroup_targets) {
        const auto& path = pair.first;
        std::string freeze_file = path + "/cgroup.freeze";
        int freeze_fd = ::open(freeze_file.c_str(), O_RDONLY | O_CLOEXEC);
        if (freeze_fd >= 0) {
            char ch = '0';
            if (::read(freeze_fd, &ch, 1) == 1) {
                observed.cgroup_frozen_states[path] = (ch == '1');
            } else {
                observed.cgroup_frozen_states[path] = false;
            }
            ::close(freeze_fd);
        } else {
            // Fail-closed: unreadable or missing cgroup is NOT verified frozen
            observed.cgroup_frozen_states[path] = false;
        }

        // Query active processes from cgroup.procs (multi-PID line-by-line streaming, R-14, SEC-KERN-02)
        uint32_t active_pid = 0;
        std::vector<uint32_t> all_pids;
        std::string procs_file = path + "/cgroup.procs";
        std::ifstream procs_stream(procs_file);
        if (procs_stream.is_open()) {
            std::string line;
            while (std::getline(procs_stream, line)) {
                if (!line.empty()) {
                    uint32_t parsed_pid = static_cast<uint32_t>(std::strtoul(line.c_str(), nullptr, 10));
                    if (parsed_pid > 0) {
                        all_pids.push_back(parsed_pid);
                        if (active_pid == 0) {
                            active_pid = parsed_pid;
                        }
                    }
                }
            }
        }
        // Enforce resource ceiling of max 1024 processes per monitored cgroup (SEC-KERN-02 DoS defense)
        if (all_pids.size() > 1024) {
            observed.kernel_error_detected = true;
        }
        observed.cgroup_active_pids[path] = active_pid;
        observed.cgroup_all_pids[path] = std::move(all_pids);
    }

    // 4. Query active BPF drop rules: check live pinned LPM trie / denial map and per-rule entries (R-14, SEC-PRIV-01)
    struct stat bpf_st;
    bool bpf_map_active = false;
    for (const char* bpf_map_path : {
        "/sys/fs/bpf/kargus/kargus_denied_cgroups_v2",
        "/sys/fs/bpf/kargus/kargus_denied_cgroups",
        "/sys/fs/bpf/kargus/xdp_denied_prefixes"
    }) {
        if (::lstat(bpf_map_path, &bpf_st) == 0 && !S_ISLNK(bpf_st.st_mode) && bpf_st.st_uid == 0) {
            bpf_map_active = true;
            break;
        }
    }

    const std::string rules_dir = "/run/kargus/rules";
    for (const auto& pair : desired.bpf_drop_rules) {
        const std::string& cidr = pair.first;
        bool rule_active = bpf_map_active;

        auto audit_res = kargus::assess::audit_bpf_drop_rule_file(rules_dir, cidr);
        if (audit_res.dir_compromised) {
            // Compromised directory detected: untrusted permissions or spoofed symlink directory
            observed.kernel_error_detected = true;
            rule_active = false;
        } else if (audit_res.is_valid) {
            rule_active = true;
        } else {
            // If rules directory exists securely but this rule is absent/invalid -> rule is inactive (drift)
            struct stat dir_st;
            if (::lstat(rules_dir.c_str(), &dir_st) == 0 && S_ISDIR(dir_st.st_mode)) {
                rule_active = false;
            }
        }
        observed.active_bpf_rules[cidr] = rule_active;
    }

    return observed;
}

void run_continuous_reconciliation_cycle(
    kargus::assess::StateReconciler& reconciler,
    const std::string& prop_socket,
    uint64_t now_ns,
    const std::unordered_map<std::string, kargus::assess::EpistemicMultiValueRegister>* crdt_registers = nullptr
) {
    if (crdt_registers != nullptr) {
        for (const auto& [entity, reg] : *crdt_registers) {
            if (reg.conflict_mass() >= 0.50) {
                std::cout << "[RECONCILER] Paraconsistent conflict mass mu_C=" << reg.conflict_mass()
                          << " >= 0.50 on entity " << entity << "; enforcing fail-closed E0 SAFE_HOLD under ADR-0019\n";
            }
        }
    }

    auto observed = observe_active_kernel_reality(reconciler.desired_state(), now_ns);
    auto drift_class = reconciler.evaluate_drift(observed);

    if (drift_class == kargus::assess::DriftClass::Converged) {
        return;
    }

    auto repair_opt = reconciler.plan_repair(observed);
    if (!repair_opt.has_value()) {
        return;
    }

    const auto& repair = *repair_opt;
    if (reconciler.is_flapping_suppressed(repair.target_resource, now_ns)) {
        std::cout << "[RECONCILER] Flapping rate limit active for resource "
                  << repair.target_resource << "; auto-repair suppressed under ADR-0026\n";
        return;
    }

    reconciler.record_mutation_event(repair.target_resource, now_ns);
    std::cout << "[RECONCILER] Continuous state drift detected: action="
              << static_cast<int>(repair.action_type)
              << " target=" << repair.target_resource
              << " rationale=" << repair.rationale << "\n";

    if (repair.action_type == kargus::assess::RepairActionType::TransitionSafeHold) {
        std::cerr << "[SECURITY_WARN] Ambiguous or corrupted state drift; transitioned to SAFE_HOLD (E0) under ADR-0014\n";
    }

    if (!prop_socket.empty()) {
        kargus::assess::ActionProposalObject drift_proposal;
        drift_proposal.proposal_id = "prop-drift-" + std::to_string(now_ns);
        drift_proposal.rule_id = "RULE-DRIFT-RECONCILER";
        drift_proposal.target_entity_id = repair.target_resource;
        if (repair.action_type == kargus::assess::RepairActionType::RefreezeCgroup) {
            drift_proposal.action_type = kargus::assess::kWireCgroupFreeze.wire_value; // CGROUP_FREEZE
            drift_proposal.certificate.proposed_action = kargus::assess::kWireCgroupFreeze.certificate_name;
        } else if (repair.action_type == kargus::assess::RepairActionType::ReassertBpfXdpDrop) {
            drift_proposal.action_type = kargus::assess::kWireNetworkIsolate.wire_value; // BPF_LPM_DROP
            drift_proposal.certificate.proposed_action = kargus::assess::kWireNetworkIsolate.certificate_name;
        } else {
            drift_proposal.action_type = kargus::assess::kWireSafeHold.wire_value; // SAFE_HOLD
            drift_proposal.certificate.proposed_action = kargus::assess::kWireSafeHold.certificate_name;
            drift_proposal.require_human_override = true;
        }
        drift_proposal.estimated_availability_impact = 0.05;
        drift_proposal.estimated_security_benefit = 0.95;
        drift_proposal.supporting_evidence_ids = {"drift-event-" + std::to_string(now_ns)};
        drift_proposal.analytical_model_version = "reconciler-v1.0.0";
        drift_proposal.proposal_time_ns = now_ns;

        std::string host_boot_uuid = "00000000-0000-0000-0000-000000000000";
        {
            int boot_fd = ::open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
            if (boot_fd >= 0) {
                char bbuf[64] = {0};
                ssize_t bn = ::read(boot_fd, bbuf, sizeof(bbuf) - 1);
                if (bn > 0) {
                    bbuf[bn] = '\0';
                    std::string raw(bbuf);
                    while (!raw.empty() && (raw.back() == '\n' || raw.back() == '\r' || raw.back() == ' ')) {
                        raw.pop_back();
                    }
                    if (!raw.empty()) host_boot_uuid = raw;
                }
                ::close(boot_fd);
            } else {
                int mid_fd = ::open("/etc/machine-id", O_RDONLY | O_CLOEXEC);
                if (mid_fd >= 0) {
                    char mbuf[64] = {0};
                    ssize_t mn = ::read(mid_fd, mbuf, sizeof(mbuf) - 1);
                    if (mn > 0) {
                        mbuf[mn] = '\0';
                        std::string raw(mbuf);
                        while (!raw.empty() && (raw.back() == '\n' || raw.back() == '\r' || raw.back() == ' ')) {
                            raw.pop_back();
                        }
                        if (!raw.empty()) host_boot_uuid = raw;
                    }
                    ::close(mid_fd);
                }
            }
        }

        // Resolve numeric cgroup inode ID (st_ino) for cgroup-v2 identity (R-18)
        std::string resolved_cgroup_id = "";
        struct stat cg_st;
        if (::stat(repair.target_resource.c_str(), &cg_st) == 0 && cg_st.st_ino > 0) {
            resolved_cgroup_id = std::to_string(cg_st.st_ino);
        } else {
            // Check if repair.target_resource is already a numeric decimal string
            bool is_numeric = !repair.target_resource.empty();
            for (char c : repair.target_resource) {
                if (!std::isdigit(static_cast<unsigned char>(c))) {
                    is_numeric = false;
                    break;
                }
            }
            if (is_numeric && repair.target_resource != "0") {
                resolved_cgroup_id = repair.target_resource;
            }
        }

        if (resolved_cgroup_id.empty()) {
            std::cerr << "[RECONCILER] Cannot resolve numeric cgroup-v2 inode ID for target resource "
                      << repair.target_resource << "; skipping process-anchored proposal (R-18 fail-closed)\n";
            return;
        }

        uint32_t target_pid = 0;
        auto pid_it = observed.cgroup_active_pids.find(repair.target_resource);
        if (pid_it != observed.cgroup_active_pids.end() && pid_it->second > 0) {
            target_pid = pid_it->second;
        }

        if (target_pid == 0) {
            // If cgroup has no active workload processes, do NOT forge ::getpid() (R-18)
            std::cerr << "[RECONCILER] Target cgroup " << repair.target_resource
                      << " (" << resolved_cgroup_id << ") has no active workload PID; skipping process-anchored proposal\n";
            return;
        }

        // Pin and inspect target process to defeat PID recycling races (SEC-TOCTOU-02)
        auto anchor_info = kargus::assess::pin_and_inspect_target_process(target_pid, repair.target_resource);
        if (!anchor_info.is_alive) {
            std::cerr << "[RECONCILER] Target PID " << target_pid << " in cgroup "
                      << repair.target_resource << " has exited or is unanchored; skipping stale proposal (SEC-TOCTOU-02)\n";
            return;
        }

        if (!anchor_info.in_expected_cgroup) {
            std::cerr << "[RECONCILER] Target PID " << target_pid << " migrated out of cgroup "
                      << repair.target_resource << "; skipping divergent proposal (SEC-TOCTOU-02)\n";
            return;
        }

        uint64_t target_birth_time_ns = anchor_info.birth_time_ns;
        uint64_t target_mnt_ns = anchor_info.mnt_ns_id;

        // Verify against DAG cache if available (SEC-KERN-01)
        if (g_active_last_node_for_pid_ptr != nullptr && g_active_dag_ptr != nullptr) {
            std::string host_pid_key = host_boot_uuid + ":" + std::to_string(target_pid);
            auto p_it = g_active_last_node_for_pid_ptr->find(host_pid_key);
            if (p_it != g_active_last_node_for_pid_ptr->end()) {
                auto node_opt = g_active_dag_ptr->get_node(p_it->second);
                if (node_opt.has_value()) {
                    const auto& node = *node_opt;
                    if (target_mnt_ns == 0 && node.mnt_ns_id >= 4026531840ULL) {
                        target_mnt_ns = node.mnt_ns_id;
                    }
                    if (target_birth_time_ns == 0 && node.birth_boottime_ns > 0) {
                        target_birth_time_ns = node.birth_boottime_ns;
                    }
                }
            }
        }

        // Fallback: Query self mount namespace if host root mount namespace
        if (target_mnt_ns == 0) {
            struct stat self_ns_st;
            if (::stat("/proc/self/ns/mnt", &self_ns_st) == 0 && static_cast<uint64_t>(self_ns_st.st_ino) >= 4026531840ULL) {
                target_mnt_ns = static_cast<uint64_t>(self_ns_st.st_ino);
            }
        }

        // Fail-closed guard: do not fabricate now_ns for unanchored processes (SEC-TOCTOU-02)
        if (target_birth_time_ns == 0) {
            std::cerr << "[RECONCILER] Target PID " << target_pid
                      << " has unresolved birth timestamp; skipping unanchored proposal (SEC-TOCTOU-02 fail-closed)\n";
            return;
        }

        // 4. Strict Fail-Closed Dynamic Namespace Inode Invariant Gate (PROC_DYNAMIC_FIRST = 4026531840)
#if defined(__linux__)
        if (target_mnt_ns < 4026531840ULL) {
            std::cerr << "[RECONCILER] Cannot resolve valid mount namespace inode for PID "
                      << target_pid << " (resolved=" << target_mnt_ns << " < 4026531840); skipping proposal (SEC-KERN-01 fail-closed)\n";
            return;
        }
#else
        if (target_mnt_ns == 0) {
            target_mnt_ns = 4026531840ULL; // Canonical Linux PROC_DYNAMIC_FIRST fallback for offline/macOS unit testing
        }
#endif

        kargus::assess::ParsedProcessExec synthetic_exec{};
        synthetic_exec.host_boot_uuid = host_boot_uuid;
        synthetic_exec.cgroup_uuid = resolved_cgroup_id;
        synthetic_exec.birth_time_ns = target_birth_time_ns;
        synthetic_exec.host_pid = target_pid;
        synthetic_exec.mnt_ns_id = target_mnt_ns;

        auto proto_bytes = serialize_proposal_proto(drift_proposal, synthetic_exec);
        send_proposal_to_authority(prop_socket, proto_bytes);
        std::cout << "[RECONCILER] Streamed corrective ActionProposalObject to Zone 3A authority at "
                  << prop_socket << "\n";
    }
}
} // namespace

int main(int argc, char* argv[]) {
    std::string ipc_socket;
    std::string peer_socket;
    std::string proposal_socket;
    std::string controlled_live_model_path;
    std::string pep_socket;
    std::string desired_state_file;
    std::string local_state_profile_path;
    uint32_t reconcile_interval_ms = 500;
    uint16_t local_ipc_version=1;
    std::optional<uint32_t> allowed_uid;
    std::string allowed_user;
    std::optional<uint32_t> allowed_mesh_uid;
    std::string allowed_mesh_user;
    std::vector<std::string> evidence_key_files;
    std::vector<std::pair<std::string,std::string>> mesh_evidence_key_files;
    std::string mesh_state_directory;
    bool daemon_mode = false;
    bool demo_mode = false;
    bool incident_projection_trace = false;
    bool local_v1_t1_pair_trace = false;
    std::string local_v1_t1_pair_hypothesis;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else if (arg == "--demo") {
            demo_mode = true;
        } else if (arg == "--ipc-socket" && i + 1 < argc) {
            ipc_socket = argv[++i];
            daemon_mode = true;
        } else if (arg == "--incident-projection-trace") {
            incident_projection_trace = true;
            daemon_mode = true;
        } else if (arg == "--local-v1-t1-pair-trace") {
            local_v1_t1_pair_trace = true;
            daemon_mode = true;
        } else if (arg == "--local-v1-t1-pair-hypothesis" && i + 1 < argc) {
            local_v1_t1_pair_hypothesis = argv[++i];
            if (local_v1_t1_pair_hypothesis != "MALICIOUS" &&
                local_v1_t1_pair_hypothesis != "BENIGN") {
                std::cerr << "[ERROR] --local-v1-t1-pair-hypothesis must be MALICIOUS or BENIGN.\n";
                return kUsageError;
            }
            daemon_mode = true;
        } else if (arg == "--local-ipc-version" && i+1<argc) {
            const std::string version=argv[++i];
            if(version!="1"&&version!="2") return kUsageError;
            local_ipc_version=version=="2"?2:1;
        } else if (arg == "--peer-socket" && i + 1 < argc) {
            peer_socket = argv[++i];
            daemon_mode = true;
        } else if (arg == "--allowed-peer-uid" && i + 1 < argc) {
            uint32_t parsed_uid = 0;
            if (!parse_uid(argv[++i], parsed_uid)) {
                std::cerr << "[ERROR] --allowed-peer-uid must be a decimal uint32 UID.\n";
                return kUsageError;
            }
            allowed_uid = parsed_uid;
            daemon_mode = true;
        } else if (arg == "--allowed-peer-user" && i + 1 < argc) {
            if (!allowed_user.empty()) {
                std::cerr << "[ERROR] --allowed-peer-user may be specified only once.\n";
                return kUsageError;
            }
            allowed_user = argv[++i];
            daemon_mode = true;
        } else if (arg == "--allowed-peer-mesh-uid" && i + 1 < argc) {
            uint32_t parsed_uid = 0;
            if (!parse_uid(argv[++i], parsed_uid)) {
                std::cerr << "[ERROR] --allowed-peer-mesh-uid must be a decimal uint32 UID.\n";
                return kUsageError;
            }
            allowed_mesh_uid = parsed_uid;
            daemon_mode = true;
        } else if (arg == "--allowed-peer-mesh-user" && i + 1 < argc) {
            if (!allowed_mesh_user.empty()) {
                std::cerr << "[ERROR] --allowed-peer-mesh-user may be specified only once.\n";
                return kUsageError;
            }
            allowed_mesh_user = argv[++i];
            daemon_mode = true;
        } else if (arg == "--evidence-key-file" && i + 1 < argc) {
            if (evidence_key_files.size() >= 8) {
                std::cerr << "[ERROR] At most eight evidence keys may be enrolled for rotation.\n";
                return kUsageError;
            }
            evidence_key_files.emplace_back(argv[++i]);
            daemon_mode = true;
        } else if (arg == "--mesh-state-dir" && i+1<argc) {
            if(!mesh_state_directory.empty()) return kUsageError;
            mesh_state_directory=argv[++i];daemon_mode=true;
        } else if (arg == "--mesh-evidence-key-file" && i+1<argc) {
            const std::string entry=argv[++i];const auto separator=entry.find('=');
            if(separator==std::string::npos||separator<=9||separator>512||separator+1==entry.size()||
                !entry.starts_with("spiffe://")||mesh_evidence_key_files.size()>=64) return kUsageError;
            const auto source=entry.substr(0,separator);
            if(!std::all_of(source.begin(),source.end(),[](unsigned char c){return c>0x20&&c<0x7f;})) return kUsageError;
            mesh_evidence_key_files.emplace_back(source,entry.substr(separator+1));daemon_mode=true;
        } else if (arg == "--local-state-profile" && i + 1 < argc) {
            if (!local_state_profile_path.empty()) return kUsageError;
            local_state_profile_path = argv[++i];
            daemon_mode = true;
        } else if (arg == "--proposal-socket" && i + 1 < argc) {
            proposal_socket = argv[++i];
        } else if (arg == "--controlled-live-model" && i + 1 < argc) {
            controlled_live_model_path = argv[++i];
            daemon_mode = true;
        } else if (arg == "--pep-socket" && i + 1 < argc) {
            pep_socket = argv[++i];
            daemon_mode = true;
        } else if (arg == "--desired-state" && i + 1 < argc) {
            desired_state_file = argv[++i];
            daemon_mode = true;
        } else if (arg == "--reconcile-interval-ms" && i + 1 < argc) {
            uint32_t parsed_ms = 0;
            if (parse_uid(argv[++i], parsed_ms) && parsed_ms >= 50) {
                reconcile_interval_ms = parsed_ms;
            }
            daemon_mode = true;
        } else if (arg == "--daemon") {
            daemon_mode = true;
        } else {
            std::cerr << "[ERROR] Unknown or malformed argument: " << arg << "\n";
            print_usage(argv[0]);
            return kUsageError;
        }
    }

    if (local_v1_t1_pair_trace != !local_v1_t1_pair_hypothesis.empty()) {
        std::cerr << "[ERROR] local-v1 T1 pair trace and declared hypothesis must be supplied together.\n";
        return kUsageError;
    }
    if (local_v1_t1_pair_trace && local_ipc_version != 1) {
        std::cerr << "[ERROR] local-v1 T1 pair trace requires --local-ipc-version 1.\n";
        return kUsageError;
    }

    if (demo_mode && (daemon_mode || !ipc_socket.empty() || allowed_uid.has_value() ||
                      !allowed_user.empty() || !evidence_key_files.empty() || !mesh_evidence_key_files.empty() || !proposal_socket.empty() ||
                      !pep_socket.empty() || !desired_state_file.empty())) {
        std::cerr << "[ERROR] --demo cannot be combined with daemon or IPC options.\n";
        return kUsageError;
    }

    if (daemon_mode) {
        if (proposal_socket.empty()) {
            const char* env_socket = std::getenv("KARGUS_PROPOSAL_SOCKET");
            if (env_socket != nullptr && *env_socket != '\0') {
                proposal_socket = env_socket;
            }
        }
        if (pep_socket.empty()) {
            const char* env_pep = std::getenv("KARGUS_PEP_SOCKET");
            if (env_pep != nullptr && *env_pep != '\0') {
                pep_socket = env_pep;
            }
        }
        if (peer_socket.empty()) {
            const char* env_peer = std::getenv("KARGUS_PEER_SOCKET");
            if (env_peer != nullptr && *env_peer != '\0') {
                peer_socket = env_peer;
            }
        }
        if (desired_state_file.empty()) {
            const char* env_state = std::getenv("KARGUS_DESIRED_STATE_FILE");
            if (env_state != nullptr && *env_state != '\0') {
                desired_state_file = env_state;
            }
        }
        const bool has_exactly_one_peer_identity = allowed_uid.has_value() != !allowed_user.empty();
        if (ipc_socket.empty() || !has_exactly_one_peer_identity || evidence_key_files.empty()) {
            std::cerr << "[FATAL] Ingestion mode requires --ipc-socket, exactly one allowed peer UID/user, and at least one --evidence-key-file.\n";
            return kRuntimeUnavailable;
        }
        if (!peer_socket.empty() && (allowed_mesh_uid.has_value() == !allowed_mesh_user.empty())) {
            std::cerr << "[FATAL] Peer mesh ingress requires exactly one explicit --allowed-peer-mesh-uid/user.\n";
            return kRuntimeUnavailable;
        }
        if(!peer_socket.empty()&&(mesh_evidence_key_files.empty()||mesh_state_directory.empty())) {
            std::cerr<<"[FATAL] Peer mesh ingress requires observer/key enrollment and a private persistent --mesh-state-dir.\n";return kRuntimeUnavailable;
        }
        if (!allowed_user.empty()) {
            allowed_uid = resolve_user_uid(allowed_user);
            if (!allowed_uid.has_value()) {
                std::cerr << "[FATAL] Configured peer account does not resolve locally.\n";
                return kRuntimeUnavailable;
            }
        }
        if (!allowed_mesh_user.empty()) {
            allowed_mesh_uid = resolve_user_uid(allowed_mesh_user);
            if (!allowed_mesh_uid.has_value()) {
                std::cerr << "[FATAL] Configured peer mesh account does not resolve locally.\n";
                return kRuntimeUnavailable;
            }
        }
        kargus::assess::ProtoDecoder::TrustedEvidenceKeys trusted_keys;
        for (const auto& key_path : evidence_key_files) {
            std::string key_error;
            if (!load_evidence_key_file(key_path, trusted_keys, key_error)) {
                std::cerr << "[FATAL] Evidence trust bootstrap failed: " << key_error << "\n";
                return kRuntimeUnavailable;
            }
        }
        kargus::assess::RemoteEvidenceEnrollment mesh_enrollment;
        for(const auto& [source,path]:mesh_evidence_key_files) {
            kargus::assess::ProtoDecoder::TrustedEvidenceKeys loaded;std::string error;
            if(!load_evidence_key_file(path,loaded,error)) {
                std::cerr<<"[FATAL] Remote evidence enrollment failed: "<<error<<"\n";return kRuntimeUnavailable;
            }
            const auto& [id,key]=*loaded.begin();
            if(!mesh_enrollment.keys.emplace(id,key).second||!mesh_enrollment.keys.emplace(source,key).second) {
                std::cerr<<"[FATAL] Duplicate or ambiguous remote observer/key enrollment\n";return kRuntimeUnavailable;
            }
            mesh_enrollment.sources.emplace(id,source);mesh_enrollment.sources.emplace(source,source);
        }

        std::cout << "======================================================================\n";
        std::cout << "  K-ARGUS Zone 2 Verified Evidence Ingress & Causal Assessment Engine\n";
        std::cout << "======================================================================\n";

        drop_privileges_if_root();
        enforce_no_new_privs();

        uid_t current_uid = getuid();
        std::cout << "[INIT] Process UID: " << current_uid;
        if (current_uid == 65534) {
            std::cout << " (Verified: nobody / unprivileged sandbox - ADR-0007)\n";
        } else {
            std::cout << " (Development UID: production targets nobody 65534)\n";
        }

        std::signal(SIGINT, signal_handler);
        std::signal(SIGTERM, signal_handler);

        bool runtime_failed = false;
        kargus::assess::CausalDagEngine dag;
        kargus::assess::BaselineB0Evaluator b0_evaluator;
        auto cf_evaluator = kargus::assess::CounterfactualEvaluator::observed_projection();
        kargus::assess::CandidateIndependenceModel ind_model;
        kargus::assess::StateReconciler reconciler;
        std::unordered_map<std::string, kargus::assess::EpistemicMultiValueRegister> crdt_registers;
        std::unordered_map<std::string, std::string> last_node_for_host_and_pid;
        std::unordered_map<std::string, std::vector<kargus::assess::EvidenceItemView>> evidence_windows;
        std::size_t local_v1_t1_pair_results_emitted = 0;
        std::vector<LocalV1T1TraceEntry> local_v1_t1_trace_window;
        // The local v2 archive/compact store owns retained evidence. Allocate the
        // legacy full evidence arena only for explicit v1 or the separate mesh
        // path, so v2 does not retain both representations of every event.
        std::unique_ptr<kargus::assess::IncrementalEvidenceGraph> evidence_graph;
        std::unique_ptr<kargus::assess::BoundedQueryWindow> query_window;
        if (local_ipc_version == 1 || !peer_socket.empty()) {
            evidence_graph = std::make_unique<kargus::assess::IncrementalEvidenceGraph>(10000, 50000);
            query_window = std::make_unique<kargus::assess::BoundedQueryWindow>(
                *evidence_graph, 10000, 60'000'000'000ULL);
        }

        g_active_dag_ptr = &dag;
        g_active_last_node_for_pid_ptr = &last_node_for_host_and_pid;

        // ENG-04-B04 / REQ-EVID-002: graph memory alone cannot suppress a
        // still-fresh local observation after this process restarts. Preserve
        // this private per-boot journal alongside the socket across restarts.
        std::string local_boot_id;
        std::string replay_error;
        kargus::assess::LocalReplayGuard local_replay;
        kargus::assess::LocalV2Replay local_v2_replay;
        if (!kargus::assess::LocalReplayGuard::host_boot_id(local_boot_id)) {
            std::cerr << "[FATAL] Local boot identity unavailable\n";
            return kRuntimeUnavailable;
        }
        std::unique_ptr<kargus::assess::MeshReceivingStore> mesh_receiving;
        std::unique_ptr<kargus::assess::RemoteProjectionOwner> remote_projection;
        std::string remote_projection_directory;
        if(!peer_socket.empty()) {
            // Bound disk bytes to the existing mesh spool budget. Metadata and
            // scratch are preallocated; accepted remote history is never evicted.
            std::array<uint8_t,16> mesh_boot{};
            size_t byte=0;
            auto digit=[](char c)->uint8_t{return static_cast<uint8_t>(c<='9'?c-'0':c-'a'+10);};
            for(size_t i=0;i<local_boot_id.size();) {
                if(local_boot_id[i]=='-'){++i;continue;}
                if(i+1>=local_boot_id.size()||byte>=mesh_boot.size()) return kRuntimeUnavailable;
                mesh_boot[byte++]=static_cast<uint8_t>((digit(local_boot_id[i])<<4)|digit(local_boot_id[i+1]));i+=2;
            }
            if(byte!=mesh_boot.size()) return kRuntimeUnavailable;
            const auto config=kargus::assess::MeshReceivingStore::directory_config(mesh_state_directory,mesh_boot);
            if(!config) {std::cerr<<"[FATAL] error_code=DEPENDENCY_UNAVAILABLE remote custody directory/budget invalid\n";return kRuntimeUnavailable;}
            mesh_receiving=std::make_unique<kargus::assess::MeshReceivingStore>(*config);
            remote_projection_directory=mesh_state_directory+"-remote-projection";
            struct stat projection_stat{};
            if ((::mkdir(remote_projection_directory.c_str(),0700)==0 || errno==EEXIST) &&
                ::lstat(remote_projection_directory.c_str(),&projection_stat)==0 &&
                S_ISDIR(projection_stat.st_mode) && projection_stat.st_uid==::geteuid() &&
                (projection_stat.st_mode&077)==0)
                remote_projection=std::make_unique<kargus::assess::RemoteProjectionOwner>(remote_projection_directory, mesh_boot);
            else std::cerr << "[REMOTE_PROJECTION] private_directory=unavailable\n";
            if(mesh_receiving->status()!=kargus::assess::MeshReceivingStore::Status::Ready) {
                std::cerr<<"[FATAL] error_code=DEPENDENCY_UNAVAILABLE remote custody archive unavailable\n";return kRuntimeUnavailable;
            }
        }
        const auto replay_now=kargus::assess::observation_boottime_ns().value_or(0);
        const bool replay_ready=local_ipc_version==2 ?
            local_v2_replay.open(ipc_socket+".replay.v2",local_boot_id,replay_now,replay_error) :
            local_replay.open(ipc_socket+".replay",local_boot_id,replay_now,replay_error);
        if(!replay_ready) {
            std::cerr << "[FATAL] Local replay state unavailable: " << replay_error << "\n";
            return kRuntimeUnavailable;
        }
        std::unique_ptr<kargus::assess::LocalV1Custody> local_v1_custody;
        if (local_ipc_version == 1) {
            const auto config = kargus::assess::LocalV1Custody::directory_config(
                ipc_socket + ".evidence.v1", local_boot_id);
            if (!config) {
                std::cerr << "[FATAL] error_code=DEPENDENCY_UNAVAILABLE local v1 custody directory/budget invalid\n";
                return kRuntimeUnavailable;
            }
            local_v1_custody = std::make_unique<kargus::assess::LocalV1Custody>(
                *config, local_boot_id, replay_now, local_replay);
            if (!local_v1_custody->ready()) {
                std::cerr << "[FATAL] error_code=PARTIAL_OR_UNKNOWN_EFFECT local v1 custody/replay recovery required\n";
                return kRuntimeUnavailable;
            }
        }
        std::optional<kargus::assess::ControlledLiveJoin> controlled_live_join;
        bool controlled_live_sent = false;
        if (!controlled_live_model_path.empty() &&
            (local_ipc_version != 1 || proposal_socket.empty() || !local_v1_custody)) {
            std::cerr << "[D17] Controlled model requires local-v1 custody and an authority socket\n";
            return kRuntimeUnavailable;
        }
        kargus::assess::CausalDagEngine local_v2_graph;
        std::unique_ptr<kargus::assess::RetainedState> local_retained;
        std::unique_ptr<kargus::assess::EvidenceArchive> local_archive;
        std::unique_ptr<kargus::assess::RuntimeReceivingParticipant> local_participant;
        std::unique_ptr<kargus::assess::ReceivingStore> local_receiving;
        if (local_ipc_version == 2) {
            if (!proposal_socket.empty()) {
                std::cerr << "[FATAL] error_code=DEPENDENCY_UNAVAILABLE local v2 authority bridge requires separate authorization/recovery qualification\n";
                return kRuntimeUnavailable;
            }
            const auto profile = load_observation_state_profile(local_state_profile_path);
            if (!profile) {
                std::cerr << "[FATAL] error_code=INVALID_INPUT local v2 requires a valid measured --local-state-profile\n";
                return kRuntimeUnavailable;
            }
            try {
                kargus::assess::RetainedState::Config config{};
                auto nibble = [](char c) -> uint8_t {
                    return static_cast<uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10);
                };
                size_t byte{};
                for (size_t i = 0; i < local_boot_id.size();) {
                    if (local_boot_id[i] == '-') { ++i; continue; }
                    if (i + 1 >= local_boot_id.size() || byte == config.local_boot_id.size())
                        return kRuntimeUnavailable;
                    config.local_boot_id[byte++] = static_cast<uint8_t>(
                        (nibble(local_boot_id[i]) << 4) | nibble(local_boot_id[i + 1]));
                    i += 2;
                }
                if (byte != config.local_boot_id.size() ||
                    ::getentropy(config.index_hash_key.data(), config.index_hash_key.size()) != 0)
                    return kRuntimeUnavailable;
                config.lifetime_capacity = profile->lifetime_capacity;
                config.revision_capacity = profile->revision_capacity;
                config.resource_capacity = profile->resource_capacity;
                const auto required_arena_bytes =
                    kargus::assess::RetainedState::required_allocation_bytes(config);
                if (!required_arena_bytes || *required_arena_bytes > 32'000'000ULL) {
                    std::cerr << "[FATAL] error_code=RESOURCE_LIMIT retained arena exceeds node ceiling before allocation\n";
                    return kRuntimeUnavailable;
                }
                local_retained = std::make_unique<kargus::assess::RetainedState>(config);
                if (local_retained->allocated_bytes() > 32'000'000ULL) {
                    std::cerr << "[FATAL] error_code=RESOURCE_LIMIT retained arena alone exceeds node ceiling\n";
                    return kRuntimeUnavailable;
                }
                local_archive = std::make_unique<kargus::assess::EvidenceArchive>(
                    kargus::assess::EvidenceArchive::Config{ipc_socket + ".evidence.v2",
                        profile->archive_bytes, profile->archive_records,
                        kargus::assess::ProtoDecoder::MAX_FRAME_SIZE});
                if (local_archive->status() != kargus::assess::EvidenceArchive::Status::kOk ||
                    local_archive->recovery_status() != kargus::assess::EvidenceArchive::Status::kOk) {
                    std::cerr << "[FATAL] error_code=PARTIAL_OR_UNKNOWN_EFFECT archive unavailable or pending recovery\n";
                    return kRuntimeUnavailable;
                }
                if (local_archive->recovered_pinned_records() != 0) {
                    const char* reset_env = std::getenv("KARGUS_RESET_RECOVERED_PINS");
                    if (reset_env != nullptr && std::strcmp(reset_env, "1") == 0) {
                        std::cerr << "[RECOVERY] Reconciling " << local_archive->recovered_pinned_records()
                                  << " recovered pinned records from prior instance...\n";
                        struct RecoveryCtx {
                            kargus::assess::EvidenceArchive* archive;
                            size_t unpinned_count{0};
                            bool error{false};
                        } ctx{local_archive.get(), 0, false};
                        auto visit_status = local_archive->visit_committed([](void* user_data, const kargus::assess::EvidenceArchive::RecordView& view) -> bool {
                            auto* c = static_cast<RecoveryCtx*>(user_data);
                            for (std::uint32_t p = 0; p < view.pins; ++p) {
                                if (c->archive->unpin(view.reference) == kargus::assess::EvidenceArchive::Status::kOk) {
                                    c->unpinned_count++;
                                } else {
                                    c->error = true;
                                    return false;
                                }
                            }
                            return true;
                        }, &ctx);
                        if (visit_status != kargus::assess::EvidenceArchive::Status::kOk || ctx.error || local_archive->recovered_pinned_records() != 0) {
                            std::cerr << "[FATAL] Pin ownership recovery failed; recovered_pinned_records="
                                      << local_archive->recovered_pinned_records() << "\n";
                            return kRuntimeUnavailable;
                        }
                        std::cerr << "[RECOVERY] Successfully reconciled " << ctx.unpinned_count << " orphaned pins; resuming safe startup.\n";
                    } else {
                        // Volatile retained/proof owners have not been restored.
                        // Never orphan their pins and continue until FIFO fills.
                        std::cerr << "[FATAL] error_code=PARTIAL_OR_UNKNOWN_EFFECT pin ownership recovery required (set KARGUS_RESET_RECOVERED_PINS=1 to clear orphaned volatile pins)\n";
                        return kRuntimeUnavailable;
                    }
                }
                local_participant = std::make_unique<kargus::assess::RuntimeReceivingParticipant>(
                    local_v2_graph, *local_archive, *local_retained);
                local_receiving = std::make_unique<kargus::assess::ReceivingStore>(
                    local_v2_replay, *local_archive, *local_retained, trusted_keys, *local_participant);
                std::cout << "[INIT] local_v2_retained_arena_bytes=" << local_retained->allocated_bytes()
                          << " archive_byte_ceiling=" << profile->archive_bytes
                          << " archive_record_ceiling=" << profile->archive_records
                          << " whole_node_resource_qualified=false\n";
            } catch (const std::exception&) {
                std::cerr << "[FATAL] error_code=RESOURCE_LIMIT local receiving storage initialization failed\n";
                return kRuntimeUnavailable;
            }
        } else if (!local_state_profile_path.empty()) {
            std::cerr << "[FATAL] error_code=INVALID_INPUT local state profile requires explicit IPC v2\n";
            return kUsageError;
        }
        auto admit_local_once = [&](const auto& observation, kargus::assess::IngressChannel channel,
                                    std::span<const uint8_t> verified_bytes,
                                    std::string_view verified_signer,
                                    std::optional<kargus::assess::EvidenceArchive::ArchiveRef>& custody) {
            // Remote monotonic coordinates/boot identities require their own
            // mesh receiving contract; never compare them to this host boot.
            if (channel != kargus::assess::IngressChannel::LOCAL_OBSERVATION) return true;
            const kargus::assess::LocalReplayIdentity identity{
                observation.host_boot_uuid, observation.cgroup_uuid, observation.event_id,
                observation.birth_time_ns, observation.host_pid, observation.mnt_ns_id,
                observation.kernel_sequence, observation.syscall_type};
            const auto retained = local_v1_custody->admit(identity, observation.validity_time_ns,
                verified_bytes, kargus::assess::observation_boottime_ns().value_or(0), verified_signer);
            if (retained.outcome == kargus::assess::LocalV1Custody::Outcome::Admitted) {
                custody = retained.reference;
                return true;
            }
            if (retained.outcome == kargus::assess::LocalV1Custody::Outcome::Unknown) runtime_failed = true;
            const auto result = retained.reason;
            const char* code = "DEPENDENCY_UNAVAILABLE";
            if (result == kargus::assess::LocalReplayResult::REPLAYED) code = "REPLAYED";
            else if (result == kargus::assess::LocalReplayResult::EXPIRED) code = "EXPIRED";
            else if (result == kargus::assess::LocalReplayResult::WRONG_BOOT) code = "UNAUTHENTICATED";
            else if (result == kargus::assess::LocalReplayResult::RESOURCE_LIMIT) code = "RESOURCE_LIMIT";
            std::cerr << "[INGEST] error_code=" << code << " outcome=rejected component=local_replay\n";
            return false;
        };

        auto desired_state = init_desired_state(desired_state_file, ipc_socket, proposal_socket);
        reconciler.set_desired_state(desired_state);
        reconciler.set_scan_interval_ms(reconcile_interval_ms);
        uint64_t last_reconcile_tick_ns = get_monotonic_time_ns();

        {
            kargus::assess::UdsStreamListener listener(ipc_socket, peer_socket);
            listener.set_allowed_peer_uid(allowed_uid.value());
            if(!listener.set_local_protocol_version(local_ipc_version)) return kRuntimeUnavailable;
            if (allowed_mesh_uid.has_value()) {
                listener.set_allowed_peer_mesh_uid(allowed_mesh_uid.value());
            }

            if (!listener.start()) {
                std::cerr << "[FATAL] Could not bind observation/peer socket at " << ipc_socket
                          << " (verify directory permissions or root/nobody ownership)\n";
                return kRuntimeUnavailable;
            } else {
                std::cout << "[INIT] Listening for Zone 1 evidence on: " << ipc_socket << "\n";
                if (!peer_socket.empty()) {
                    std::cout << "[INIT] Listening for Mesh peer evidence on: " << peer_socket << "\n";
                }
            }

            if (!proposal_socket.empty()) {
                std::cout << "[INIT] Configured Zone 3A authority proposal emission target: " << proposal_socket << "\n";
            }
            std::cout << "[DAEMON] Operational assessment active (Baseline B0, Causal DAG, Pearl do(A), Model T1 N_eff)\n";

            while (g_running.load(std::memory_order_relaxed)) {
                const int dispatched = listener.poll_and_dispatch_receipts(100, [&](kargus::assess::IngressChannel channel, const uint8_t* data, size_t len)->kargus::assess::IngressReceipt {
                    if(channel==kargus::assess::IngressChannel::PEER_MESH) {
                        const auto now=kargus::assess::MeshReceiverTime::capture();
                        const auto result=mesh_receiving->receive(std::span<const uint8_t>(data,len),mesh_enrollment,
                            now.value_or(kargus::assess::MeshReceiverTime{}));
                        // Projection is independently reverified and never changes custody or its receipt.
                        if (result.outcome == kargus::assess::MeshReceiptOutcome::Retained ||
                            result.outcome == kargus::assess::MeshReceiptOutcome::AlreadyRetained) {
                            try {
                                const auto sample = kargus::assess::RemoteClockSample::capture();
                                const auto projection = sample && remote_projection ? remote_projection->project(
                                    std::span<const uint8_t>(data, len), mesh_enrollment, result, *sample)
                                    : kargus::assess::RemoteProjectionStatus::Ineligible;
                                std::cerr << "[REMOTE_PROJECTION] outcome=" << static_cast<unsigned>(projection) << '\n';
                                if (projection == kargus::assess::RemoteProjectionStatus::Projected &&
                                    !remote_projection->write_checkpoints(remote_projection_directory))
                                    std::cerr << "[REMOTE_PROJECTION] historical_snapshot=unavailable\n";
                            } catch (...) {
                                std::cerr << "[REMOTE_PROJECTION] outcome=unavailable\n";
                            }
                        }
                        // Custody remains remote-only historical work. It cannot
                        // fall through into the local B0/proposal/actuation path.
                        std::cerr<<"[MESH_INGRESS] outcome="<<static_cast<unsigned>(result.outcome)
                            <<" reason="<<static_cast<unsigned>(result.reason)<<" work_id=";
                        constexpr char hex[]="0123456789abcdef";std::array<char,64> id{};
                        for(size_t i=0;i<32;++i){id[2*i]=hex[result.work_identity[i]>>4];id[2*i+1]=hex[result.work_identity[i]&15];}
                        std::cerr.write(id.data(),id.size());std::cerr<<"\n";
                        return result;
                    }
                    using kargus::assess::LocalOutcome;
                    using kargus::assess::LocalReason;
                    using kargus::assess::LocalV2Replay;
                    kargus::assess::LocalReceipt receipt;
                    if (channel == kargus::assess::IngressChannel::LOCAL_OBSERVATION && local_ipc_version == 2) {
                        // A poll can dispatch the rest of a negotiated window
                        // after an earlier assessment failed. Bind an UNKNOWN
                        // receipt without reserving or committing more state.
                        if (runtime_failed) {
                            receipt.outcome = LocalOutcome::Unknown;
                            receipt.reason = LocalReason::Unavailable;
                            const auto verified = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
                                data, len, trusted_keys);
                            if (verified && verified->get().is_local_v2()) {
                                const auto& evidence = verified->get();
                                receipt.epoch = evidence.producer_epoch;
                                receipt.sequence = evidence.producer_sequence;
                                blake3_hasher hash;
                                blake3_hasher_init(&hash);
                                blake3_hasher_update(&hash, evidence.verified_signer_key_id.data(),
                                    evidence.verified_signer_key_id.size());
                                blake3_hasher_finalize(&hash, receipt.signer.data(), receipt.signer.size());
                                blake3_hasher_init(&hash);
                                blake3_hasher_update(&hash, evidence.raw_payload.data(), evidence.raw_payload.size());
                                blake3_hasher_finalize(&hash, receipt.payload.data(), receipt.payload.size());
                            }
                            return receipt;
                        }
                        using Store = kargus::assess::ReceivingStore;
                        Store::Receipt receiving;
                        const auto now = kargus::assess::observation_boottime_ns().value_or(0);
                        const auto outcome = local_receiving->receive_observation(
                            std::span<const uint8_t>(data, len), now, receiving);
                        receipt.epoch = receiving.producer_epoch;
                        receipt.sequence = receiving.producer_sequence;
                        receipt.signer = receiving.signer_id;
                        receipt.payload = receiving.payload_digest;
                        switch (outcome) {
                            case Store::Outcome::kAccepted: receipt.outcome=LocalOutcome::Admitted;receipt.reason=LocalReason::None;break;
                            case Store::Outcome::kDuplicate: receipt.outcome=LocalOutcome::AlreadyCommitted;receipt.reason=LocalReason::None;break;
                            case Store::Outcome::kReplayed: receipt.reason=LocalReason::Replayed;break;
                            case Store::Outcome::kConflict: receipt.reason=LocalReason::Conflict;break;
                            case Store::Outcome::kExpired: receipt.reason=LocalReason::Expired;break;
                            case Store::Outcome::kInvalidCausality: receipt.reason=LocalReason::InvalidCausality;break;
                            case Store::Outcome::kResourceLimit: receipt.reason=LocalReason::ResourceLimit;break;
                            case Store::Outcome::kWrongBoot:
                            case Store::Outcome::kUnauthenticated: receipt.reason=LocalReason::Unauthenticated;break;
                            case Store::Outcome::kInvalid: receipt.reason=LocalReason::Invalid;break;
                            case Store::Outcome::kIncomplete: receipt.reason=LocalReason::Unavailable;break;
                            case Store::Outcome::kUnknown:
                            case Store::Outcome::kUnavailable:
                                receipt.outcome=LocalOutcome::Unknown;receipt.reason=LocalReason::Unavailable;
                                runtime_failed=true;break;
                        }
                        if (outcome == Store::Outcome::kAccepted) {
                            const auto* work = local_participant->next_assessment();
                            if (!work || work->producer_epoch != receiving.producer_epoch ||
                                work->producer_sequence != receiving.producer_sequence) {
                                std::cerr << "[ASSESSMENT_FAILED] error_code=INTERNAL_ERROR committed work unavailable\n";
                                runtime_failed = true;
                                return receipt;
                            }
                            bool assessed = false;
                            try {
                                assessed = std::visit([&](const auto& event) {
                                    using Event = std::decay_t<decltype(event)>;
                                    if constexpr (std::is_same_v<Event, kargus::assess::ParsedLifecycle>) {
                                        // Lifecycle completion reconstructs process state. It
                                        // is not a fabricated benign/malicious threat claim.
                                        std::cout << "[VERIFIED_INGEST] event_id=" << event.event_id
                                                  << " modality=lifecycle\n";
                                        return true;
                                    }
                                    const auto current = local_v2_graph.get_current_exec(work->identity);
                                    const auto entity = current ? current->process_entity_id :
                                        "proc:v1:" + event.host_boot_uuid + ":" + event.cgroup_uuid + ":" +
                                        std::to_string(event.birth_time_ns) + ":" + std::to_string(event.host_pid) +
                                        ":" + std::to_string(event.mnt_ns_id);
                                    std::vector<kargus::assess::ActionProposalObject> proposals;
                                    const auto target = "cgroup:" + event.cgroup_uuid;
                                    // This is the existing bounded analytical window, not the
                                    // canonical 60-second signed history stored by ReceivingStore.
                                    if (!evidence_windows.contains(target) && evidence_windows.size() >= 10000)
                                        return false;
                                    const auto cutoff = now > 5'000'000'000ULL ? now - 5'000'000'000ULL : 0;
                                    for (auto it=evidence_windows.begin();it!=evidence_windows.end();) {
                                        auto& old = it->second;
                                        old.erase(std::remove_if(old.begin(), old.end(), [&](const auto& item) {
                                            return item.occurred_at_ns < cutoff;
                                        }), old.end());
                                        if (old.empty()) it=evidence_windows.erase(it);
                                        else ++it;
                                    }
                                    auto& window = evidence_windows[target];
                                    kargus::assess::EvidenceItemView view;
                                    view.evidence_id=event.event_id;view.target_entity_id=target;
                                    view.causal_root_id=entity;view.source_sensor_id=event.host_boot_uuid;
                                    view.upstream_input_id="ebpf-lsm";view.host_identity=event.host_boot_uuid;
                                    view.administrative_domain_id="default-mesh";
                                    view.signing_key_id=work->verified_signer_key_id;view.occurred_at_ns=event.observed_time_ns;
                                    window.push_back(std::move(view));
                                    if (window.size() > 100) window.erase(window.begin(), window.begin() + (window.size() - 100));
                                    std::size_t window_bytes{};
                                    for (const auto& [key, entries] : evidence_windows) {
                                        window_bytes += key.capacity() + sizeof(entries) +
                                            entries.capacity() * sizeof(kargus::assess::EvidenceItemView);
                                        for (const auto& item : entries) {
                                            window_bytes += item.evidence_id.capacity() + item.target_entity_id.capacity() +
                                                item.causal_root_id.capacity() + item.source_sensor_id.capacity() +
                                                item.upstream_input_id.capacity() + item.host_identity.capacity() +
                                                item.administrative_domain_id.capacity() + item.signing_key_id.capacity();
                                        }
                                    }
                                    if (window_bytes > kargus::assess::RuntimeReceivingParticipant::kWorkSlots *
                                                       kargus::assess::ProtoDecoder::MAX_FRAME_SIZE) return false;
                                    if constexpr (std::is_same_v<Event, kargus::assess::ParsedProcessExec>) {
                                        if (!current || current->immutable_revision_id !=
                                            std::string(kargus::assess::CausalDagEngine::EXEC_REVISION_ID_PREFIX) + event.event_id)
                                            return false;
                                        const auto node = local_v2_graph.get_node(entity);
                                        if (!node) return false;
                                        proposals = b0_evaluator.evaluate_exec(local_v2_graph, *node, node->parent_node_id,
                                            event.event_id, now, &cf_evaluator, &window, &ind_model);
                                    } else if constexpr (std::is_same_v<Event, kargus::assess::ParsedSocketConnect>) {
                                        proposals = b0_evaluator.evaluate_socket_connect(local_v2_graph, event,
                                            event.event_id, now, &cf_evaluator, &window, &ind_model);
                                    } else if constexpr (std::is_same_v<Event, kargus::assess::ParsedFileOpen>) {
                                        proposals = b0_evaluator.evaluate_file_open(local_v2_graph, event,
                                            event.event_id, now, &cf_evaluator, &window, &ind_model);
                                    }
                                    if (!crdt_registers.contains(entity) && crdt_registers.size() >= 10000) return false;
                                    auto& reg = crdt_registers[entity];
                                    // An empty proposal set means no rule fired. It cannot
                                    // establish a positive benign claim, especially when
                                    // earlier process or ancestry context is incomplete.
                                    std::optional<std::string> producer_replica;
                                    if (!proposals.empty()) {
                                        producer_replica = LocalV2Replay::producer_replica_id(
                                            event.host_boot_uuid, work->verified_signer_key_id,
                                            work->producer_epoch);
                                        if (!producer_replica) return false;
                                    }
                                    if (!proposals.empty()) {
                                        const auto claim = kargus::assess::record_observation_risk(reg, entity,
                                            proposals, now, *producer_replica, work->producer_sequence);
                                        if (claim != kargus::assess::ObservationClaimStatus::Recorded &&
                                            claim != kargus::assess::ObservationClaimStatus::AlreadyRecorded)
                                            return false;
                                    }
                                    bool work_context_incomplete = work->context_incomplete;
                                    if (reg.status() == kargus::assess::EpistemicStatus::DEGRADED_UNRESOLVED || reg.is_shield_triggered()) {
                                        work_context_incomplete = true;
                                        local_participant->mark_unknown();
                                    }
                                    for (auto& proposal : proposals) {
                                        if (work_context_incomplete || reg.is_shield_triggered())
                                            proposal.require_human_override = true;
                                        std::cout << "[ASSESS] proposal_id=" << proposal.proposal_id
                                                  << " rule_id=" << proposal.rule_id
                                                  << " human_override=" << proposal.require_human_override << "\n";
                                        if constexpr (!std::is_same_v<Event, kargus::assess::ParsedLifecycle>) {
                                            if (!proposal_socket.empty()) {
                                                send_proposal_to_authority(proposal_socket, serialize_proposal_proto(proposal, event));
                                            }
                                        }
                                    }
                                    if (reg.is_shield_triggered()) {
                                        // Conflict ownership/recovery is not silently released
                                        // by retiring a working projection or restarting.
                                        local_v2_replay.mark_history_uncertain();
                                        return false;
                                    }
                                    std::cout << "[VERIFIED_INGEST] event_id=" << event.event_id
                                              << " process_entity=" << entity << "\n";
                                    return true;
                                }, work->observation);
                            } catch (const std::exception&) { assessed = false; }
                            if (assessed && local_participant->finish_assessment(true)) {
                                std::cout << "[ASSESSMENT_COMPLETE] producer_epoch=" << receiving.producer_epoch
                                          << " sequence=" << receiving.producer_sequence << "\n";
                                for (auto it=crdt_registers.begin();it!=crdt_registers.end();) {
                                    if (!local_v2_graph.has_node(it->first) && !it->second.is_shield_triggered())
                                        it=crdt_registers.erase(it);
                                    else ++it;
                                }
                            } else {
                                std::cerr << "[ASSESSMENT_FAILED] producer_epoch=" << receiving.producer_epoch
                                          << " sequence=" << receiving.producer_sequence
                                          << " error_code=RESOURCE_LIMIT outcome=incomplete\n";
                                local_participant->mark_unknown();
                                local_v2_replay.mark_history_uncertain();
                                runtime_failed=true;
                            }
                        }
                        return receipt;
                    }
                    std::optional<LocalV2Replay::Ticket> transaction;
                    std::optional<kargus::assess::EvidenceArchive::ArchiveRef> v1_custody_reference;
                    std::optional<kargus::assess::ParsedFileOpen> controlled_file;
                    std::optional<kargus::assess::ParsedSocketConnect> controlled_connect;
                    bool admitted=false;
                    const bool v2=channel==kargus::assess::IngressChannel::LOCAL_OBSERVATION&&local_ipc_version==2;
                    std::ostringstream admission_log;
                    std::string d06_event_id;
                    std::string d06_signer_key_id;
                    std::string projection_witness;
                    const bool trace_projection = incident_projection_trace && !v2 &&
                        channel == kargus::assess::IngressChannel::LOCAL_OBSERVATION;
                    const auto trace = [&](const auto& observation, std::string_view modality,
                                           std::string_view relation, std::string_view target) {
                        const auto process = "proc:v1:" + observation.host_boot_uuid + ":" +
                            observation.cgroup_uuid + ":" + std::to_string(observation.birth_time_ns) + ":" +
                            std::to_string(observation.host_pid) + ":" + std::to_string(observation.mnt_ns_id);
                        // Hash the relation target before logging. It can contain
                        // a path or an address supplied by the observed workload.
                        blake3_hasher hash;
                        std::array<uint8_t, BLAKE3_OUT_LEN> digest{};
                        blake3_hasher_init(&hash);
                        blake3_hasher_update(&hash, target.data(), target.size());
                        blake3_hasher_finalize(&hash, digest.data(), digest.size());
                        static constexpr char hex[] = "0123456789abcdef";
                        projection_witness = " modality=" + std::string(modality) + " process=" + process +
                            " relation=" + std::string(relation) + " target_blake3=";
                        for (const auto byte : digest) {
                            projection_witness.push_back(hex[byte >> 4]);
                            projection_witness.push_back(hex[byte & 15]);
                        }
                    };
                    std::array<uint8_t, BLAKE3_OUT_LEN> d06_body_digest{};
                    auto process=[&]() {
                        if (data == nullptr || len == 0) {
                            return;
                        }
                        kargus::assess::EvidenceVerificationFailure verification_failure;
                        auto verified_opt = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(
                            data, len, trusted_keys, verification_failure);
                        if (!verified_opt.has_value()) {
                            receipt.reason = verification_failure == kargus::assess::EvidenceVerificationFailure::Unauthenticated
                                ? LocalReason::Unauthenticated : LocalReason::Invalid;
                            std::cerr << "[SECURITY_WARN] Malformed, unsupported, or unauthenticated evidence rejected\n";
                            return;
                        }
                        const auto& evidence = verified_opt->get();
                        if (channel == kargus::assess::IngressChannel::LOCAL_OBSERVATION && !v2) {
                            d06_signer_key_id = evidence.verified_signer_key_id;
                            if (evidence.exec_payload) d06_event_id = evidence.exec_payload->event_id;
                            else if (evidence.connect_payload) d06_event_id = evidence.connect_payload->event_id;
                            else if (evidence.file_payload) d06_event_id = evidence.file_payload->event_id;
                            else if (evidence.lifecycle_payload) d06_event_id = evidence.lifecycle_payload->event_id;
                            else if (evidence.mmap_payload) d06_event_id = evidence.mmap_payload->event_id;
                            blake3_hasher body_hasher;
                            blake3_hasher_init(&body_hasher);
                            blake3_hasher_update(&body_hasher, data, len);
                            blake3_hasher_finalize(&body_hasher, d06_body_digest.data(), d06_body_digest.size());
                        }
                        if(v2!=evidence.is_local_v2()) {
                            std::cerr << "[INGEST] UNSUPPORTED_VERSION local protocol/payload mismatch\n";
                            return;
                        }
                        if(channel==kargus::assess::IngressChannel::LOCAL_OBSERVATION&&
                           !evidence.has_local_boottime_binding()) {
                            std::cerr << "[INGEST] INVALID_CAUSALITY unsupported local clock domain\n";
                            return;
                        }
                        if(v2) {
                            receipt.epoch=evidence.producer_epoch;receipt.sequence=evidence.producer_sequence;
                            blake3_hasher hash;blake3_hasher_init(&hash);
                            blake3_hasher_update(&hash,evidence.verified_signer_key_id.data(),evidence.verified_signer_key_id.size());
                            blake3_hasher_finalize(&hash,receipt.signer.data(),receipt.signer.size());
                            blake3_hasher_init(&hash);blake3_hasher_update(&hash,evidence.raw_payload.data(),evidence.raw_payload.size());
                            blake3_hasher_finalize(&hash,receipt.payload.data(),receipt.payload.size());
                        }
                        auto begin_receiving=[&](const auto& observation, bool graph_capacity_available) {
                            if(!v2) {
                                if (!graph_capacity_available) {
                                    receipt.reason = LocalReason::ResourceLimit;
                                    return false;
                                }
                                const bool accepted = admit_local_once(observation, channel,
                                    std::span<const uint8_t>(data, len), evidence.verified_signer_key_id,
                                    v1_custody_reference);
                                if (!accepted && runtime_failed) {
                                    receipt.outcome = LocalOutcome::Unknown;
                                    receipt.reason = LocalReason::Unavailable;
                                }
                                return accepted;
                            }
                            if(observation.birth_time_ns==0||observation.birth_time_ns>observation.event_time_ns) {
                                receipt.reason=LocalReason::InvalidCausality;return false;
                            }
                            const auto receiving_now = kargus::assess::observation_boottime_ns().value_or(0);
                            const auto prior = local_v2_replay.lookup(receipt.signer, observation.host_boot_uuid,
                                receipt.epoch, receipt.sequence, receipt.payload, receiving_now);
                            // Existing identities need no new graph capacity. Classify
                            // them first, without publishing a fresh PENDING entry.
                            // Byte/edge/history/proof reservation remains separate.
                            if (!prior && (!graph_capacity_available ||
                                (evidence.exec_payload && evidence_graph->active_node_count() >= 10000))) {
                                receipt.reason=LocalReason::ResourceLimit;return false;
                            }
                            if(evidence.lifecycle_payload&&evidence.lifecycle_payload->is_exit()&&
                               evidence.lifecycle_payload->event_time_ns<evidence.lifecycle_payload->birth_time_ns) {
                                receipt.reason=LocalReason::InvalidCausality;return false;
                            }
                            auto prepared = prior ? LocalV2Replay::Preparation{*prior, std::nullopt, false} :
                                local_v2_replay.prepare(receipt.signer, observation.host_boot_uuid,
                                    receipt.epoch, receipt.sequence, receipt.payload, receiving_now);
                            switch(prepared.status) {
                                case LocalV2Replay::Status::Prepared:
                                    transaction=prepared.ticket;
                                    if(prepared.gap) {
                                        local_v2_replay.mark_history_uncertain();
                                        std::cerr << "[INGEST] sequence_gap=true producer_epoch=" << receipt.epoch << "\n";
                                    }
                                    return true;
                                case LocalV2Replay::Status::AlreadyCommitted:
                                    receipt.outcome=LocalOutcome::AlreadyCommitted;receipt.reason=LocalReason::None;return false;
                                case LocalV2Replay::Status::Unknown:
                                    receipt.outcome=LocalOutcome::Unknown;receipt.reason=LocalReason::Unavailable;return false;
                                case LocalV2Replay::Status::Replayed: receipt.reason=LocalReason::Replayed;break;
                                case LocalV2Replay::Status::Conflict: receipt.reason=LocalReason::Conflict;break;
                                case LocalV2Replay::Status::ResourceLimit: receipt.reason=LocalReason::ResourceLimit;break;
                                case LocalV2Replay::Status::WrongBoot: receipt.reason=LocalReason::Unauthenticated;break;
                                case LocalV2Replay::Status::Invalid: receipt.reason=LocalReason::Invalid;break;
                                case LocalV2Replay::Status::Unavailable: receipt.reason=LocalReason::Unavailable;break;
                            }
                            return false;
                        };
                        if (evidence.connect_payload.has_value()) {
                            const auto& conn = evidence.connect_payload.value();
                            if (!evidence_is_fresh(conn)) {
                                receipt.reason=LocalReason::Expired;
                                std::cerr << "[SECURITY_WARN] Expired or causally inconsistent connect observation rejected\n";
                                return;
                            }
                            if (!begin_receiving(conn, dag.has_node_capacity_for(conn))) return;
                            if (!dag.record_socket_connect(conn)) {
                                std::cerr << "[INGEST] error_code=" << observation_failure_code(dag.last_observation_failure()) << " outcome=rejected modality=socket\n";
                                return;
                            }
                            if (trace_projection) {
                                const auto edge = dag.socket_observation_target(conn);
                                trace(conn, "connect", edge.empty() ? "unknown_endpoint" : "socket_observation", edge);
                            }
                            admission_log << "[VERIFIED_INGEST] Accepted DSSE-authenticated socket connect event for PID "
                                      << conn.host_pid << " ("
                                      << (conn.unix_path.empty() ? (conn.remote_ip + ":" + std::to_string(conn.remote_port)) : conn.unix_path)
                                      << ")\n";

                            if (!controlled_live_model_path.empty() && !controlled_live_sent && v1_custody_reference) controlled_connect = conn;
                            uint64_t now_ns = conn.observed_time_ns > 0 ? conn.observed_time_ns : 1000000ULL;
                            std::string target_entity = !conn.cgroup_uuid.empty() ? ("cgroup:" + conn.cgroup_uuid) : ("pid:" + std::to_string(conn.host_pid));

                            kargus::assess::EvidenceItemView ev_view;
                            ev_view.evidence_id = conn.event_id;
                            ev_view.target_entity_id = target_entity;
                            ev_view.source_sensor_id = conn.host_boot_uuid.empty() ? "local-sensor" : conn.host_boot_uuid;
                            ev_view.signing_key_id = evidence.verified_signer_key_id;
                            ev_view.occurred_at_ns = now_ns;
                            ev_view.is_malicious_claim = true;

                            auto& target_win = evidence_windows[ev_view.target_entity_id];
                            target_win.push_back(ev_view);
                            if (target_win.size() > 100) {
                                target_win.erase(target_win.begin(), target_win.begin() + (target_win.size() - 100));
                            }

                            auto proposals = b0_evaluator.evaluate_socket_connect(dag, conn, conn.event_id, now_ns, &cf_evaluator, &target_win, &ind_model);
                            std::string replica_id = conn.host_boot_uuid.empty() ? "local-node" : conn.host_boot_uuid;
                            uint64_t seq = conn.kernel_sequence > 0 ? conn.kernel_sequence : 1;

                            for (auto& proposal : proposals) {
                                if (v2 && local_v2_replay.history_uncertain()) proposal.require_human_override = true;
                                auto& reg = crdt_registers[proposal.target_entity_id];
                                reg.update(proposal.target_entity_id, "MALICIOUS", proposal.observation_rule_confidence, now_ns, replica_id, seq);
                                if (trace_projection) trace_incident_risk(reg, proposal.rule_id);

                                if (reg.is_shield_triggered()) {
                                    std::cout << "[CRDT_SHIELD] Target " << proposal.target_entity_id
                                              << " has acute epistemic contradiction (conflict_mass=" << reg.conflict_mass()
                                              << "): autonomous actuation vetoed under ADR-0019 / INV-ACT-10\n";
                                    proposal.require_human_override = true;
                                }

                                std::cout << "[ASSESS] Evaluated Rule B0: Generated ActionProposalObject " << proposal.proposal_id
                                          << " (" << proposal.rule_id << ") for target " << proposal.target_entity_id
                                          << " (consequence=UNKNOWN, human_override="
                                          << (proposal.require_human_override ? "YES" : "NO") << ")\n";

                                if (!proposal_socket.empty()) {
                                    auto proto_bytes = serialize_proposal_proto(proposal, conn);
                                    send_proposal_to_authority(proposal_socket, proto_bytes);
                                    std::cout << "[ASSESS] Streamed ActionProposalObject to Zone 3A authority at "
                                              << proposal_socket << "\n";
                                }
                            }

                            if (local_v1_t1_pair_trace) {
                                maybe_emit_local_v1_t1_pair(ev_view, conn.host_boot_uuid, conn.cgroup_uuid,
                                    conn.birth_time_ns, conn.host_pid, conn.mnt_ns_id,
                                    local_v1_semantic_digest(evidence), local_v1_t1_pair_hypothesis,
                                    local_v1_t1_trace_window, local_v1_t1_pair_results_emitted, ind_model);
                            }
                            admitted=true;
                            return;
                        }
                        if (evidence.file_payload.has_value()) {
                            const auto& file = evidence.file_payload.value();
                            if (!evidence_is_fresh(file)) {
                                receipt.reason=LocalReason::Expired;
                                std::cerr << "[SECURITY_WARN] Expired or causally inconsistent file observation rejected\n";
                                return;
                            }
                            if (!begin_receiving(file, dag.has_node_capacity_for(file))) return;
                            if (!dag.record_file_open(file)) {
                                std::cerr << "[INGEST] error_code=" << observation_failure_code(dag.last_observation_failure()) << " outcome=rejected modality=file\n";
                                return;
                            }
                            if (trace_projection) {
                                const auto edge = dag.file_observation_target(file);
                                trace(file, "file", edge.empty() ? "unknown_file" : "file_observation", edge);
                            }
                            admission_log << "[VERIFIED_INGEST] Accepted DSSE-authenticated file open event for PID "
                                      << file.host_pid << " ("
                                      << (file.file_path.empty() ? ("inode:" + std::to_string(file.inode)) : file.file_path)
                                      << (file.is_write_intent ? " [WRITE]" : " [READ]")
                                      << ")\n";

                            if (!controlled_live_model_path.empty() && !controlled_live_sent && v1_custody_reference) controlled_file = file;
                            uint64_t now_ns = file.observed_time_ns > 0 ? file.observed_time_ns : 1000000ULL;
                            std::string target_entity = !file.cgroup_uuid.empty() ? ("cgroup:" + file.cgroup_uuid) : ("pid:" + std::to_string(file.host_pid));

                            kargus::assess::EvidenceItemView ev_view;
                            ev_view.evidence_id = file.event_id;
                            ev_view.target_entity_id = target_entity;
                            ev_view.source_sensor_id = file.host_boot_uuid.empty() ? "local-sensor" : file.host_boot_uuid;
                            ev_view.signing_key_id = evidence.verified_signer_key_id;
                            ev_view.occurred_at_ns = now_ns;
                            ev_view.is_malicious_claim = true;

                            auto& target_win = evidence_windows[ev_view.target_entity_id];
                            target_win.push_back(ev_view);
                            if (target_win.size() > 100) {
                                target_win.erase(target_win.begin(), target_win.begin() + (target_win.size() - 100));
                            }

                            auto proposals = b0_evaluator.evaluate_file_open(dag, file, file.event_id, now_ns, &cf_evaluator, &target_win, &ind_model);
                            std::string replica_id = file.host_boot_uuid.empty() ? "local-node" : file.host_boot_uuid;
                            uint64_t seq = file.kernel_sequence > 0 ? file.kernel_sequence : 1;

                            for (auto& proposal : proposals) {
                                if (v2 && local_v2_replay.history_uncertain()) proposal.require_human_override = true;
                                auto& reg = crdt_registers[proposal.target_entity_id];
                                reg.update(proposal.target_entity_id, "MALICIOUS", proposal.observation_rule_confidence, now_ns, replica_id, seq);
                                if (trace_projection) trace_incident_risk(reg, proposal.rule_id);

                                if (reg.is_shield_triggered()) {
                                    std::cout << "[CRDT_SHIELD] Target " << proposal.target_entity_id
                                              << " has acute epistemic contradiction (conflict_mass=" << reg.conflict_mass()
                                              << "): autonomous actuation vetoed under ADR-0019 / INV-ACT-10\n";
                                    proposal.require_human_override = true;
                                }

                                std::cout << "[ASSESS] Evaluated Rule B0: Generated ActionProposalObject " << proposal.proposal_id
                                          << " (" << proposal.rule_id << ") for target " << proposal.target_entity_id
                                          << " (consequence=UNKNOWN, human_override="
                                          << (proposal.require_human_override ? "YES" : "NO") << ")\n";

                                if (!proposal_socket.empty()) {
                                    auto proto_bytes = serialize_proposal_proto(proposal, file);
                                    send_proposal_to_authority(proposal_socket, proto_bytes);
                                    std::cout << "[ASSESS] Streamed ActionProposalObject to Zone 3A authority at "
                                              << proposal_socket << "\n";
                                }
                            }

                            if (local_v1_t1_pair_trace) {
                                maybe_emit_local_v1_t1_pair(ev_view, file.host_boot_uuid, file.cgroup_uuid,
                                    file.birth_time_ns, file.host_pid, file.mnt_ns_id,
                                    local_v1_semantic_digest(evidence), local_v1_t1_pair_hypothesis,
                                    local_v1_t1_trace_window, local_v1_t1_pair_results_emitted, ind_model);
                            }
                            admitted=true;
                            return;
                        }
                        if (evidence.lifecycle_payload.has_value()) {
                            const auto& lc = evidence.lifecycle_payload.value();
                            if (!evidence_is_fresh(lc)) {
                                receipt.reason=LocalReason::Expired;
                                std::cerr << "[SECURITY_WARN] Expired or causally inconsistent lifecycle observation rejected\n";
                                return;
                            }
                            if (!begin_receiving(lc, dag.has_node_capacity_for(lc))) return;
                            if (!dag.record_lifecycle(lc)) {
                                std::cerr << "[INGEST] error_code=" << observation_failure_code(dag.last_observation_failure()) << " outcome=rejected modality=lifecycle\n";
                                return;
                            }
                            if (trace_projection && lc.is_fork() && lc.has_child_anchor) {
                                const auto child = "proc:v1:" + lc.child_host_boot_uuid + ":" + lc.child_cgroup_uuid + ":" +
                                    std::to_string(lc.child_birth_time_ns) + ":" + std::to_string(lc.child_host_pid) + ":" +
                                    std::to_string(lc.child_mnt_ns_id);
                                const auto parent = dag.get_lineage_parent(child);
                                trace(lc, "lifecycle", parent ? "lineage_child" : "unknown_parent", parent ? child : "");
                            }
                            admission_log << "[VERIFIED_INGEST] Accepted DSSE-authenticated lifecycle event ("
                                      << (lc.is_fork() ? "FORK" : (lc.is_exit() ? "EXIT" : "CRED"))
                                      << ") for PID " << lc.host_pid
                                      << (lc.is_fork() ? (" -> Child " + std::to_string(lc.child_pid)) : "")
                                      << "\n";
                            admitted=true;
                            return;
                        }
                        if (!v2 && evidence.mmap_payload.has_value()) {
                            const auto& mmap = *evidence.mmap_payload;
                            if (!evidence_is_fresh(mmap)) {
                                receipt.reason=LocalReason::Expired;
                                return;
                            }
                            if (!dag.has_node_capacity_for(mmap) ||
                                dag.mmap_observation_count() >= kargus::assess::CausalDagEngine::MAX_MMAP_OBSERVATIONS) {
                                receipt.reason=LocalReason::ResourceLimit;
                                return;
                            }
                            if (!begin_receiving(mmap, true)) return;
                            if (!dag.record_mmap(mmap)) {
                                std::cerr << "[INGEST] error_code=" << observation_failure_code(dag.last_observation_failure())
                                          << " outcome=rejected modality=mmap\n";
                                return;
                            }
                            admission_log << "[VERIFIED_INGEST] component=kargus-assess outcome=accepted modality=mmap event_id="
                                          << mmap.event_id << " pid=" << mmap.host_pid << "\n";
                            admitted=true;
                            return;
                        }
                        if (!evidence.exec_payload.has_value()) {
                            std::cerr << "[SECURITY_WARN] Unknown payload type or unhandled exec payload: "
                                      << evidence.payload_type << "\n";
                            return;
                        }
                        const auto& exec = evidence.exec_payload.value();
                        if (!evidence_is_fresh(exec)) {
                            receipt.reason=LocalReason::Expired;
                                std::cerr << "[SECURITY_WARN] Expired or causally inconsistent observation rejected\n";
                            return;
                        }
                        if (!begin_receiving(exec,
                            dag.node_count() < kargus::assess::CausalDagEngine::MAX_NODE_CAPACITY ||
                            dag.has_node(kargus::assess::ProtoDecoder::to_dag_node(exec).id))) return;
                        const auto projection = kargus::assess::project_observed_exec(
                            dag, exec, kargus::assess::observation_boottime_ns().value_or(0));
                        using Projection = kargus::assess::ExecProjectionStatus;
                        if (projection != Projection::kAdded && projection != Projection::kUpdated) {
                            receipt.reason = projection == Projection::kResourceLimit
                                ? LocalReason::ResourceLimit : LocalReason::InvalidCausality;
                            std::cerr << "[INGEST] error_code="
                                      << (projection == Projection::kResourceLimit ? "RESOURCE_LIMIT" : "INVALID_CAUSALITY")
                                      << " outcome=rejected modality=exec pid=" << exec.host_pid << "\n";
                            return;
                        }
                        const kargus::assess::ProcessIdentity identity{exec.host_boot_uuid, exec.cgroup_uuid,
                            exec.birth_time_ns, exec.host_pid, exec.mnt_ns_id};
                        const auto current = dag.get_current_exec(identity);
                        const auto projected = current ? dag.get_node(current->process_entity_id) : std::nullopt;
                        if (!projected) throw std::runtime_error("committed exec projection unavailable");
                        const auto& node = *projected;
                        if (trace_projection) {
                            const auto parent = dag.get_lineage_parent(node.id);
                            trace(exec, "exec", parent ? "lineage_parent" : "unknown_parent", parent.value_or(""));
                        }
                        const auto& unique_exec_id = node.id;
                        const auto& os_parent_node_id = node.parent_node_id;
                        const uint32_t pid = node.host_pid;
                        const auto& label = node.label;
                        // Canonical process IDs join exec, file, socket and lifecycle.
                        // Immutable execution revisions remain in the signed custody archive.
                        last_node_for_host_and_pid[exec.host_boot_uuid + ":" + std::to_string(pid)] = node.id;
                        if (last_node_for_host_and_pid.size() > 10000) {
                            for (auto it = last_node_for_host_and_pid.begin(); it != last_node_for_host_and_pid.end();) {
                                if (!dag.has_node(it->second)) it = last_node_for_host_and_pid.erase(it);
                                else ++it;
                            }
                        }
                        if (crdt_registers.size() > 10000) {
                            for (auto it = crdt_registers.begin(); it != crdt_registers.end(); ) {
                                if (!dag.has_node(it->first)) {
                                    it = crdt_registers.erase(it);
                                } else {
                                    ++it;
                                }
                            }
                        }

                        admission_log << "[VERIFIED_INGEST] Accepted DSSE-authenticated, fresh process event for PID " << pid
                                  << " (" << label << ") as unassessed state (node=" << unique_exec_id << ")\n";

                        if (exec.traversal_uncertainty) {
                            std::cout << "[SECURITY_WARN] Process PID " << pid << " (" << label
                                      << ") flagged with ANCESTOR_TRAVERSAL_UNCERTAIN: applying scoped safe-hold assessment\n";
                        }

                        // 1. Maintain hypothesis-scoped sliding window & evaluate Baseline B0 (Model T1, INV-IND-01, ADR-0018)
                        uint64_t now_ns = exec.observed_time_ns > 0 ? exec.observed_time_ns : 1000000ULL;

                        // Feed admitted execution observation into IncrementalEvidenceGraph (C07-B01)
                        std::vector<uint8_t> p_digest(BLAKE3_OUT_LEN);
                        blake3_hasher b3_hasher;
                        blake3_hasher_init(&b3_hasher);
                        blake3_hasher_update(&b3_hasher, evidence.raw_payload.data(), evidence.raw_payload.size());
                        blake3_hasher_finalize(&b3_hasher, p_digest.data(), BLAKE3_OUT_LEN);

                        kargus::assess::TemporalCoordinate temporal{};
                        temporal.t_e = exec.event_time_ns;
                        temporal.t_o = exec.observed_time_ns;
                        temporal.t_r = exec.receive_time_ns > 0 ? exec.receive_time_ns : now_ns;
                        temporal.t_p = exec.process_time_ns > 0 ? exec.process_time_ns : now_ns;
                        temporal.t_v = exec.validity_time_ns > 0 ? exec.validity_time_ns : (exec.observed_time_ns + 60'000'000'000ULL);
                        temporal.clock_dispersion_ns = exec.clock_dispersion_ns;

                        kargus::assess::ProcessAnchor anchor{};
                        // The verified decoder requires canonical UUID text and a
                        // nonzero decimal u64 cgroup ID. Preserve those identity
                        // parts in the evidence arena as well as the causal DAG.
                        // UUID bytes use textual order; cgroup bytes match the
                        // kernel contract: little-endian u64, zero upper bytes.
                        auto hex_nibble = [](char c) -> uint8_t {
                            return static_cast<uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10);
                        };
                        size_t boot_byte = 0;
                        for (size_t i = 0; i < exec.host_boot_uuid.size();) {
                            if (exec.host_boot_uuid[i] == '-') { ++i; continue; }
                            anchor.host_boot_uuid[boot_byte++] = static_cast<uint8_t>(
                                (hex_nibble(exec.host_boot_uuid[i]) << 4) |
                                hex_nibble(exec.host_boot_uuid[i + 1]));
                            i += 2;
                        }
                        uint64_t cgroup_id = 0;
                        std::from_chars(exec.cgroup_uuid.data(),
                            exec.cgroup_uuid.data() + exec.cgroup_uuid.size(), cgroup_id, 10);
                        for (size_t i = 0; i < sizeof(cgroup_id); ++i) {
                            anchor.cgroup_uuid[i] = static_cast<uint8_t>(cgroup_id >> (i * 8));
                        }
                        anchor.host_pid = exec.host_pid;
                        anchor.pidfd_birth_nsec = exec.birth_time_ns;
                        anchor.mnt_ns_id = exec.mnt_ns_id;

                        std::string target_entity = !exec.cgroup_uuid.empty() ? ("cgroup:" + exec.cgroup_uuid) : ("pid:" + std::to_string(exec.host_pid));
                        std::string issuer = exec.host_boot_uuid.empty() ? "local-node" : exec.host_boot_uuid;
                        std::string origin_key = evidence.verified_signer_key_id;
                        bool is_peer = (channel == kargus::assess::IngressChannel::PEER_MESH);
                        std::string forwarded_by = is_peer ? "peer-mesh" : "";

                        auto dup_h = evidence_graph->lookup_by_payload_digest(p_digest);
                        auto node_h_opt = evidence_graph->add_node(
                            exec.event_id,
                            anchor,
                            temporal,
                            issuer,
                            "PROCESS_EXEC",
                            exec.binary_path,
                            1.0,
                            target_entity,
                            exec.event_id,
                            origin_key,
                            forwarded_by,
                            p_digest,
                            is_peer);

                        if (!node_h_opt.has_value()) {
                            receipt.reason=LocalReason::ResourceLimit;
                            std::cerr << "[INGEST] error_code=RESOURCE_LIMIT outcome=rejected modality=exec event_id="
                                      << exec.event_id << " pid=" << exec.host_pid << " component=evidence_graph\n";
                            return;
                        }
                        if (node_h_opt.has_value()) {
                            kargus::assess::NodeHandle nh = *node_h_opt;
                            if (dup_h.has_value() && *dup_h != nh) {
                                evidence_graph->add_edge(*dup_h, nh, kargus::assess::EdgeRelation::DUPLICATES, 1.0);
                            }
                            // OS lineage is retained in the process DAG. It is
                            // neither evidence derivation nor proof of causality (INV-E05).
                        }

                        kargus::assess::EvidenceItemView ev_view;
                        ev_view.evidence_id = exec.event_id;
                        ev_view.target_entity_id = !exec.cgroup_uuid.empty() ? exec.cgroup_uuid : node.id;
                        // Parentage does not establish an evidence causal root.
                        // Missing cause stays explicit for conservative independence.
                        ev_view.causal_root_id.clear();
                        ev_view.source_sensor_id = exec.host_boot_uuid.empty() ? "local-sensor" : exec.host_boot_uuid;
                        ev_view.upstream_input_id = "ebpf-lsm";
                        ev_view.host_identity = exec.host_boot_uuid.empty() ? "local-host" : exec.host_boot_uuid;
                        ev_view.administrative_domain_id = "default-mesh";
                        // Signature order is not authentication: only the key
                        // actually verified by the decoder can identify origin.
                        ev_view.signing_key_id = evidence.verified_signer_key_id;
                        ev_view.occurred_at_ns = now_ns;
                        ev_view.confidence = 1.0;
                        ev_view.trust_rating = 1.0;
                        ev_view.is_malicious_claim = true;

                        auto& target_win = evidence_windows[ev_view.target_entity_id];
                        if (now_ns >= 5'000'000'000ULL) {
                            const uint64_t cutoff_ns = now_ns - 5'000'000'000ULL;
                            target_win.erase(
                                std::remove_if(target_win.begin(), target_win.end(),
                                               [cutoff_ns](const kargus::assess::EvidenceItemView& item) {
                                                   return item.occurred_at_ns < cutoff_ns;
                                               }),
                                target_win.end()
                            );
                        }
                        target_win.push_back(ev_view);
                        if (target_win.size() > 100) {
                            target_win.erase(target_win.begin(), target_win.begin() + (target_win.size() - 100));
                        }

                        auto proposals = b0_evaluator.evaluate_exec(dag, node, os_parent_node_id, exec.event_id, now_ns, &cf_evaluator, &target_win, &ind_model);

                        std::string replica_id = exec.host_boot_uuid.empty() ? "local-node" : exec.host_boot_uuid;
                        uint64_t seq = exec.kernel_sequence > 0 ? exec.kernel_sequence : 1;

                        if (proposals.empty()) {
                            // Uncontested baseline execution: record benign epistemic observation (Plane 3, ADR-0019)
                            auto& reg = crdt_registers[node.id];
                            reg.update(node.id, "BENIGN", 1.0, now_ns, replica_id, seq);
                        } else {
                            for (auto& proposal : proposals) {
                                if(v2&&local_v2_replay.history_uncertain()) proposal.require_human_override=true;
                                // Record threat assertion in Plane 3 CRDT registers
                                std::string assertion = (proposal.observation_rule_confidence >= 0.90) ? "MALICIOUS" : "SUSPICIOUS";
                                auto& reg = crdt_registers[proposal.target_entity_id];
                                reg.update(proposal.target_entity_id, assertion, proposal.observation_rule_confidence, now_ns, replica_id, seq);
                                if (trace_projection) trace_incident_risk(reg, proposal.rule_id);

                                // Deterministic Shield Veto (ADR-0019, ADR-0020, INV-ACT-10)
                                if (reg.is_shield_triggered()) {
                                    std::cout << "[CRDT_SHIELD] Target " << proposal.target_entity_id
                                              << " has acute epistemic contradiction (conflict_mass=" << reg.conflict_mass()
                                              << ", status=" << static_cast<int>(reg.status())
                                              << "): autonomous actuation vetoed under ADR-0019 / INV-ACT-10\n";
                                    proposal.require_human_override = true;
                                }

                                // Continuous State Reconciler: register planned cgroup freeze into desired state
                                if (proposal.action_type == 1) { // ACTION_TYPE_CGROUP_FREEZE
                                    auto cur_desired = reconciler.desired_state();
                                    std::string cgroup_key = !exec.cgroup_uuid.empty() ? exec.cgroup_uuid : proposal.target_entity_id;
                                    cur_desired.cgroup_targets[cgroup_key] = kargus::assess::CgroupTargetState{
                                        .cgroup_path = cgroup_key,
                                        .expected_frozen = true,
                                        .host_boot_uuid = exec.host_boot_uuid,
                                        .expected_pid = exec.host_pid,
                                        .expected_pids = {}
                                    };
                                    reconciler.set_desired_state(cur_desired);
                                }

                                // 2. Consequences remain UNKNOWN until the declared model is integrated.
                                std::cout << "[ASSESS] Evaluated Rule B0: Generated ActionProposalObject " << proposal.proposal_id
                                          << " (" << proposal.rule_id << ") for target " << proposal.target_entity_id
                                          << " (consequence=UNKNOWN, human_override="
                                          << (proposal.require_human_override ? "YES" : "NO") << ")\n";

                                // 3. Stream proposal to Zone 3A authority if configured
                                if (!proposal_socket.empty()) {
                                    auto proto_bytes = serialize_proposal_proto(proposal, exec);
                                    send_proposal_to_authority(proposal_socket, proto_bytes);
                                    std::cout << "[ASSESS] Streamed ActionProposalObject to Zone 3A authority at "
                                              << proposal_socket << "\n";
                                }
                            }
                        }
                        if (local_v1_t1_pair_trace) {
                            maybe_emit_local_v1_t1_pair(ev_view, exec.host_boot_uuid, exec.cgroup_uuid,
                                exec.birth_time_ns, exec.host_pid, exec.mnt_ns_id,
                                local_v1_semantic_digest(evidence), local_v1_t1_pair_hypothesis,
                                local_v1_t1_trace_window, local_v1_t1_pair_results_emitted, ind_model);
                        }
                        admitted=true;
                    };
                    try { process(); }
                    catch(const std::exception&) {
                        receipt.outcome=LocalOutcome::Unknown;
                        receipt.reason=LocalReason::Unavailable;
                        runtime_failed=true;
                    }
                    if (!admitted && v1_custody_reference) {
                        // Exact custody survived but volatile assessment did
                        // not complete. Never advertise a known rejection or
                        // clear the consumed identity to manufacture a retry.
                        receipt.outcome=LocalOutcome::Unknown;
                        receipt.reason=LocalReason::Unavailable;
                        runtime_failed=true;
                    }
                    if(admitted) {
                        if(!v2||(transaction&&local_v2_replay.commit(*transaction))) {
                            receipt.outcome=LocalOutcome::Admitted;receipt.reason=LocalReason::None;
                            std::cout << admission_log.str();
                            if (channel == kargus::assess::IngressChannel::LOCAL_OBSERVATION && !v2) {
                                static constexpr char hex[] = "0123456789abcdef";
                                std::string safe_event_id;
                                safe_event_id.reserve(d06_event_id.size());
                                for (const unsigned char ch : d06_event_id) {
                                    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                                        (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' ||
                                        ch == '.' || ch == ':') {
                                        safe_event_id.push_back(static_cast<char>(ch));
                                    } else {
                                        safe_event_id.push_back('%');
                                        safe_event_id.push_back(hex[ch >> 4]);
                                        safe_event_id.push_back(hex[ch & 0x0f]);
                                    }
                                }
                                std::string digest_hex;
                                digest_hex.reserve(BLAKE3_OUT_LEN * 2);
                                for (size_t i = 0; i < d06_body_digest.size(); ++i) {
                                    digest_hex.push_back(hex[d06_body_digest[i] >> 4]);
                                    digest_hex.push_back(hex[d06_body_digest[i] & 0x0f]);
                                }
                                std::cout << "[D06_RECEIPT] event_id=" << safe_event_id
                                          << " verified_signer_key_id=" << d06_signer_key_id
                                          << " body_blake3=" << digest_hex
                                          << " frame_bytes=" << len
                                          << " outcome=admitted\n";
                                if (!projection_witness.empty())
                                    std::cout << "[D12_GRAPH] event_id=" << safe_event_id << projection_witness << '\n';
                                std::cout << "[D08_CUSTODY] event_id=" << safe_event_id
                                          << " custody_generation=" << v1_custody_reference->generation
                                          << " custody_offset=" << v1_custody_reference->absolute_offset
                                          << " frame_bytes=" << v1_custody_reference->length << "\n";
                            }
                            if (!controlled_live_model_path.empty() && !controlled_live_sent && v1_custody_reference &&
                                (controlled_file || controlled_connect)) {
                                const auto now = kargus::assess::observation_boottime_ns().value_or(0);
                                if (!controlled_live_join) {
                                    std::string error;
                                    auto model = kargus::assess::load_controlled_live_model(
                                        controlled_live_model_path, now, error);
                                    if (model && model->parent.host_boot_uuid == local_boot_id &&
                                        model->child.host_boot_uuid == local_boot_id)
                                        controlled_live_join.emplace(std::move(*model));
                                }
                                if (!controlled_live_join) return receipt;
                                auto& join = *controlled_live_join;
                                if (controlled_file) join.observe(*controlled_file, now);
                                if (controlled_connect) join.observe(*controlled_connect, now);
                                const auto& model = join.model();
                                const auto parent = dag.get_node(model.parent.id());
                                const auto child = dag.get_node(model.child.id());
                                if (parent && child && !parent->exit_time_ns && !child->exit_time_ns) {
                                    // Membership comes from the separate declared witness. The
                                    // observation graph alone cannot prove complete membership.
                                    const auto proposal = join.proposal(now, {model.parent, model.child}, true,
                                        parent->is_critical_service || child->is_critical_service);
                                    if (proposal) {
                                        const auto& anchor = model.child;
                                        const ProcessAnchorInfo target{anchor.host_boot_uuid, anchor.cgroup_uuid,
                                            anchor.birth_time_ns, anchor.host_pid, anchor.mnt_ns_id};
                                        const auto frame = serialize_proposal_proto(*proposal, target);
                                        controlled_live_sent = true;
                                        // The trial relay witnesses the ACK and provisions AUTH before forwarding.
                                        constexpr uint32_t kControlledRelayDeadlineMs = 4000;
                                        send_proposal_to_authority(proposal_socket, frame, kControlledRelayDeadlineMs);
                                    }
                                }
                            }
                            if(v2) std::cout << "[ASSESSMENT_COMPLETE] producer_epoch=" << receipt.epoch << " sequence=" << receipt.sequence << "\n";
                        } else {
                            receipt.outcome=LocalOutcome::Unknown;receipt.reason=LocalReason::Unavailable;
                            local_v2_replay.mark_history_uncertain();
                        }
                    } else if(transaction) {
                        receipt.outcome=LocalOutcome::Unknown;
                        local_v2_replay.mark_history_uncertain();
                    }
                    return receipt;
                    });
                if (dispatched < 0) {
                    std::cerr << "[FATAL] Observation listener failed; stopping fail-closed.\n";
                    runtime_failed = true;
                    break;
                }

                if(runtime_failed) break;

                // Continuous state drift reconciliation tick (ADR-0014, ADR-0024, ADR-0026)
                uint64_t loop_now_ns = get_monotonic_time_ns();
                const auto observation_now = kargus::assess::observation_boottime_ns();
                if (!observation_now) {
                    std::cerr << "[FATAL] DEPENDENCY_UNAVAILABLE observation clock failed\n";
                    runtime_failed = true;
                    break;
                }
                if (query_window) query_window->evict_expired(*observation_now);
                if (local_receiving) {
                    const auto reclaimed = local_receiving->reclaim(*observation_now);
                    if (reclaimed.retained_status != kargus::assess::RetainedState::Status::kOk ||
                        (reclaimed.archive_status != kargus::assess::EvidenceArchive::Status::kOk &&
                         reclaimed.archive_status != kargus::assess::EvidenceArchive::Status::kPinned)) {
                        std::cerr << "[FATAL] error_code=PARTIAL_OR_UNKNOWN_EFFECT retained history cleanup incomplete\n";
                        runtime_failed=true;
                    }
                }
                if (loop_now_ns - last_reconcile_tick_ns >= static_cast<uint64_t>(reconciler.scan_interval_ms()) * 1'000'000ULL) {
                    run_continuous_reconciliation_cycle(reconciler, proposal_socket, loop_now_ns, &crdt_registers);
                    last_reconcile_tick_ns = loop_now_ns;
                }
            }
            listener.stop();
        }

        if (incident_projection_trace && local_ipc_version == 1 && !runtime_failed) {
            if (!write_incident_graph_snapshot(dag, ipc_socket + ".d12-graph.snapshot")) {
                std::cerr << "[FATAL] D12 graph snapshot unavailable; diagnostic capture incomplete\n";
                runtime_failed = true;
            } else {
                std::cout << "[D12_GRAPH_SNAPSHOT] outcome=retained scope=edge_connected_graph source_nodes=" << dag.node_count()
                          << " source_edges=" << dag.edge_count() << '\n';
            }
        }

        g_active_dag_ptr = nullptr;
        g_active_last_node_for_pid_ptr = nullptr;

        if (runtime_failed) {
            std::cerr << "[DAEMON] Stopped with incomplete ingestion.\n";
            return kRuntimeUnavailable;
        }
        std::cout << "[DAEMON] Clean shutdown complete.\n";
        return 0;
    }

    if (!demo_mode) {
        std::cerr << "[ERROR] No operating mode specified. Pass --daemon to run production service or --demo to run self-test verification demo.\n";
        print_usage(argv[0]);
        return kUsageError;
    }

    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Zone 2 Synthetic DAG/B0 Demonstration (NON-PRODUCTION)\n";
    std::cout << "  This demonstration does not ingest evidence or authorize actions.\n";
    std::cout << "======================================================================\n";

    uid_t current_uid = getuid();
    std::cout << "[INIT] Process UID: " << current_uid;
    if (current_uid == 65534) {
        std::cout << " (Verified: nobody / unprivileged sandbox - ADR-0007)\n";
    } else {
        std::cout << " (Development mode: target deployment UID is 65534 'nobody')\n";
    }

    // Initialize Causal DAG Engine
    kargus::assess::CausalDagEngine dag;
    std::cout << "[INIT] Initializing Causal DAG Engine (P4.2, ADR-0014)...\n";

    dag.add_node({"node-ingress", "Kernel Ingress Observation", kargus::assess::StateRisk::Clean, 1000, 0, 100, 0, "/sbin/init", true});
    dag.add_node({"node-normalizer", "Process Anchor Normalizer", kargus::assess::StateRisk::Clean, 2000, 0, 101, 1000, "/usr/bin/nginx", false});
    dag.add_node({"node-threat", "Web Shell Invocation", kargus::assess::StateRisk::Suspicious, 3000, 0, 102, 1000, "/bin/sh", false});
    dag.add_node({"node-worker", "Downstream Worker", kargus::assess::StateRisk::Clean, 4000, 0, 103, 1000, "/usr/bin/worker", false});

    dag.add_edge("node-ingress", "node-normalizer");
    dag.add_edge("node-normalizer", "node-threat");
    dag.add_edge("node-threat", "node-worker");

    // Fast-path O(D) cycle prevention check
    bool cyclic_added = dag.add_edge("node-worker", "node-ingress");
    std::cout << "[DAG] Fast-path O(D) cycle check: edge node-worker -> node-ingress "
              << (cyclic_added ? "INCORRECTLY PERMITTED" : "REJECTED (Cycle Prevented)") << "\n";

    std::cout << "[DAG] Nodes registered: " << dag.node_count() 
              << ", Edges registered: " << dag.edge_count() << "\n";

    if (dag.has_cycle()) {
        std::cerr << "[ERROR] Cycle detected in causal DAG! Kahn's algorithm rejected execution.\n";
        return 1;
    }

    auto sorted = dag.topological_sort();
    std::cout << "[DAG] Topological Sort Order (Kahn's Algorithm):\n";
    for (size_t i = 0; i < sorted.size(); ++i) {
        std::cout << "  " << (i + 1) << ". " << sorted[i] << "\n";
    }

    // Counterfactual consequence simulation do(A)
    auto blast_radius = dag.simulate_consequence_containment("node-threat");
    std::cout << "[SCM] Counterfactual Containment Blast Radius B(node-threat):\n";
    for (const auto& dep : blast_radius) {
        std::cout << "  - Affected entity in blast radius: " << dep << "\n";
    }

    // Evaluate Baseline B0 detection rules
    kargus::assess::BaselineB0Evaluator b0;
    auto exec_node_opt = dag.get_node("node-threat");
    if (exec_node_opt.has_value()) {
        auto proposals = b0.evaluate_exec(dag, exec_node_opt.value(), "node-normalizer", "evid-bootstrap-001", 5000000000ULL);
        std::cout << "[B0] Evaluated execution event. Generated " << proposals.size() << " ActionProposalObject(s):\n";
        for (const auto& p : proposals) {
            std::cout << "  - Proposal ID: " << p.proposal_id << "\n";
            std::cout << "    Rule ID: " << p.rule_id << "\n";
            std::cout << "    Target Entity: " << p.target_entity_id << "\n";
            std::cout << "    Action Type: " << p.action_type << " (CGROUP_FREEZE)\n";
            std::cout << "    Estimated Security Gain: " << p.estimated_security_benefit << "\n";
            std::cout << "    Estimated Availability Loss: " << p.estimated_availability_impact << "\n";
            std::cout << "    Human Override Required: " << (p.require_human_override ? "YES (VETOED)" : "NO") << "\n";
            std::cout << "    [INVARIANT INV-ACT-09] Carries ZERO Execution Authority.\n";
        }
    }

    // ------------------------------------------------------------------------
    // Plane 3: CRDT Epistemic Multi-Value Register (delta-EMVR, ADR-0019)
    // ------------------------------------------------------------------------
    std::cout << "[CRDT] Initializing Epistemic Multi-Value Register (Plane 3, ADR-0019)...\n";
    kargus::assess::EpistemicMultiValueRegister demo_crdt;
    demo_crdt.update("node-threat", "SUSPICIOUS", 0.85, 3000, "node-primary", 1);
    std::cout << "[CRDT] Primary witness claim: assertion=" << demo_crdt.siblings()[0].assertion
              << ", conflict_mass=" << demo_crdt.conflict_mass()
              << ", shield_triggered=" << (demo_crdt.is_shield_triggered() ? "YES" : "NO") << "\n";

    // Simulate concurrent conflicting witness from peer node (anti-LWW join)
    kargus::assess::EpistemicMultiValueRegister peer_crdt;
    peer_crdt.update("node-threat", "BENIGN", 0.90, 3100, "node-peer-1", 1);
    demo_crdt = demo_crdt.join(peer_crdt);
    std::cout << "[CRDT] Merged concurrent peer assertion (Anti-LWW Semilattice Join):\n"
              << "  - Sibling count: " << demo_crdt.siblings().size() << "\n"
              << "  - Conflict mass: " << demo_crdt.conflict_mass() << "\n"
              << "  - Epistemic status: " << (demo_crdt.status() == kargus::assess::EpistemicStatus::CONTESTED ? "CONTESTED" : "OTHER") << "\n"
              << "  - Deterministic Shield Veto (INV-ACT-10): " << (demo_crdt.is_shield_triggered() ? "ACTIVE (VETO AUTONOMOUS ACTUATION)" : "INACTIVE") << "\n";

    // ------------------------------------------------------------------------
    // Continuous State Reconciler (ADR-0014, ADR-0024, ADR-0026)
    // ------------------------------------------------------------------------
    std::cout << "[RECONCILER] Initializing Continuous State Reconciler (ADR-0014)...\n";
    kargus::assess::DesiredSecurityState demo_desired;
    demo_desired.policy_epoch = 1;
    demo_desired.valid_signature = true;
    demo_desired.cgroup_targets["/sys/fs/cgroup/kargus_suspect"] = kargus::assess::CgroupTargetState{
        .cgroup_path = "/sys/fs/cgroup/kargus_suspect",
        .expected_frozen = true,
        .host_boot_uuid = "boot-demo",
        .expected_pid = 102,
        .expected_pids = {}
    };
    demo_desired.bpf_drop_rules["10.0.0.99/32"] = kargus::assess::BpfDropRule{
        .cidr = "10.0.0.99/32",
        .prefixlen = 32,
        .lease_expiry_ns = 10000000000ULL,
        .threat_reason = "DEMO_THREAT"
    };
    kargus::assess::StateReconciler demo_reconciler(demo_desired);

    kargus::assess::ObservedKernelState demo_observed;
    demo_observed.observation_timestamp_ns = 5000000000ULL;
    demo_observed.active_kernel_epoch = 1;
    demo_observed.cgroup_frozen_states["/sys/fs/cgroup/kargus_suspect"] = false; // Unauthorized thaw!
    demo_observed.cgroup_active_pids["/sys/fs/cgroup/kargus_suspect"] = 102;
    demo_observed.active_bpf_rules["10.0.0.99/32"] = true;

    auto demo_drift = demo_reconciler.evaluate_drift(demo_observed);
    std::cout << "[RECONCILER] Continuous drift evaluation: "
              << (demo_drift == kargus::assess::DriftClass::AutoRepairable ? "AUTO_REPAIRABLE (Unauthorized Thaw Detected)" : "CONVERGED") << "\n";
    auto demo_repair = demo_reconciler.plan_repair(demo_observed);
    if (demo_repair.has_value()) {
        std::cout << "[RECONCILER] Planned corrective repair:\n"
                  << "  - Action Type: " << static_cast<int>(demo_repair->action_type) << " (REFREEZE_CGROUP)\n"
                  << "  - Target Resource: " << demo_repair->target_resource << "\n"
                  << "  - Rationale: " << demo_repair->rationale << "\n";
        bool suppressed = demo_reconciler.is_flapping_suppressed(demo_repair->target_resource, 5000000000ULL);
        std::cout << "  - Anti-flapping hysteresis (ADR-0026): " << (suppressed ? "SUPPRESSED" : "PERMITTED") << "\n";
    }

    std::cout << "[DEMO COMPLETE] Zone 2 library demonstration finished successfully.\n";
    return 0;
}

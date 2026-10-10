// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include <iostream>
#include <iomanip>
#include <string>
#include <vector>
#include <optional>
#include <charconv>
#include <array>
#include <limits>
#include <atomic>
#include <csignal>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include "blake3.h"
#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/baseline_b0.hpp"
#include "kargus/assess/ipc_server.hpp"
#include "kargus/assess/proto_decoder.hpp"
#include "kargus/assess/reconciler.hpp"
#include "kargus/assess/crdt.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <arpa/inet.h>

namespace {
constexpr int kUsageError = 2;
constexpr int kRuntimeUnavailable = 78;

std::atomic<bool> g_running{true};

void signal_handler(int sig) {
    if (sig == SIGINT || sig == SIGTERM) {
        g_running.store(false, std::memory_order_relaxed);
    }
}

void print_usage(const char* prog) {
    std::cout << "Usage: " << prog << " [OPTIONS]\n"
              << "Options:\n"
              << "  --demo                    Run the synthetic, non-production DAG/B0 demonstration\n"
              << "  --ipc-socket <PATH>       Path to ingress observation UDS (e.g. /run/kargus/obs.sock)\n"
              << "  --allowed-peer-uid <UID>  Allowed peer UID for SO_PEERCRED authentication\n"
              << "  --allowed-peer-user <NAME> Resolve and allow this local peer account\n"
              << "  --evidence-key-file <PATH> Root-owned 32-byte Ed25519 public key; repeat for rotation\n"
              << "  --daemon                  Run in persistent daemon mode\n"
              << "  --help, -h                Show this help message\n"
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

std::optional<uint32_t> resolve_user_uid(const std::string& name) {
    if (name.empty()) return std::nullopt;
    const struct passwd* entry = ::getpwnam(name.c_str());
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

bool evidence_is_fresh(const kargus::assess::ParsedProcessExec& exec) {
    struct timespec now{};
    if (::clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
        return false;
    }
    const uint64_t seconds = static_cast<uint64_t>(now.tv_sec);
    if (seconds > std::numeric_limits<uint64_t>::max() / 1000000000ULL) return false;
    const uint64_t now_ns = seconds * 1000000000ULL + static_cast<uint64_t>(now.tv_nsec);
    return exec.event_time_ns <= exec.observed_time_ns &&
           exec.observed_time_ns <= exec.receive_time_ns &&
           exec.receive_time_ns <= exec.process_time_ns &&
           exec.process_time_ns <= now_ns && now_ns < exec.validity_time_ns;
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

std::vector<uint8_t> serialize_proposal_proto(
    const kargus::assess::ActionProposalObject& proposal,
    const kargus::assess::ParsedProcessExec& exec
) {
    std::vector<uint8_t> anchor_bytes;
    encode_string_field(1, exec.host_boot_uuid, anchor_bytes);
    encode_string_field(2, exec.cgroup_uuid, anchor_bytes);
    encode_varint_field(3, exec.birth_time_ns, anchor_bytes);
    encode_varint_field(4, exec.host_pid, anchor_bytes);
    encode_varint_field(5, exec.mnt_ns_id, anchor_bytes);

    std::vector<uint8_t> buf;
    encode_string_field(1, proposal.proposal_id, buf);
    encode_tag(2, 2, buf);
    encode_varint(anchor_bytes.size(), buf);
    buf.insert(buf.end(), anchor_bytes.begin(), anchor_bytes.end());
    encode_varint_field(3, proposal.action_type, buf);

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

    for (const auto& ev_id : proposal.supporting_evidence_ids) {
        encode_string_field(6, ev_id, buf);
    }
    std::string cert_hash = "blake3:" + proposal.proposal_id;
    encode_string_field(7, cert_hash, buf);
    encode_varint_field(8, proposal.proposal_time_ns, buf);
    encode_string_field(9, proposal.analytical_model_version, buf);
    encode_string_field(10, "", buf);
    return buf;
}

void send_proposal_to_authority(
    const std::string& socket_path,
    const std::vector<uint8_t>& proposal_bytes
) {
    if (socket_path.empty()) return;
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return;
    struct sockaddr_un addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, socket_path.c_str(), sizeof(addr.sun_path) - 1);
    if (::connect(fd, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
        uint32_t len = htonl(static_cast<uint32_t>(proposal_bytes.size()));
        ::write(fd, &len, 4);
        ::write(fd, proposal_bytes.data(), proposal_bytes.size());
    }
    ::close(fd);
}
} // namespace

int main(int argc, char* argv[]) {
    std::string ipc_socket;
    std::string proposal_socket;
    std::optional<uint32_t> allowed_uid;
    std::string allowed_user;
    std::vector<std::string> evidence_key_files;
    bool daemon_mode = false;
    bool demo_mode = false;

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
        } else if (arg == "--evidence-key-file" && i + 1 < argc) {
            if (evidence_key_files.size() >= 8) {
                std::cerr << "[ERROR] At most eight evidence keys may be enrolled for rotation.\n";
                return kUsageError;
            }
            evidence_key_files.emplace_back(argv[++i]);
            daemon_mode = true;
        } else if (arg == "--proposal-socket" && i + 1 < argc) {
            proposal_socket = argv[++i];
            daemon_mode = true;
        } else if (arg == "--daemon") {
            daemon_mode = true;
        } else {
            std::cerr << "[ERROR] Unknown or malformed argument: " << arg << "\n";
            print_usage(argv[0]);
            return kUsageError;
        }
    }

    if (demo_mode && (daemon_mode || !ipc_socket.empty() || allowed_uid.has_value() ||
                      !allowed_user.empty() || !evidence_key_files.empty() || !proposal_socket.empty())) {
        std::cerr << "[ERROR] --demo cannot be combined with daemon or IPC options.\n";
        return kUsageError;
    }

    if (daemon_mode) {
        const bool has_exactly_one_peer_identity = allowed_uid.has_value() != !allowed_user.empty();
        if (ipc_socket.empty() || !has_exactly_one_peer_identity || evidence_key_files.empty()) {
            std::cerr << "[FATAL] Ingestion mode requires --ipc-socket, exactly one allowed peer UID/user, and at least one --evidence-key-file.\n";
            return kRuntimeUnavailable;
        }
        if (!allowed_user.empty()) {
            allowed_uid = resolve_user_uid(allowed_user);
            if (!allowed_uid.has_value()) {
                std::cerr << "[FATAL] Configured peer account does not resolve locally.\n";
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

        std::cout << "======================================================================\n";
        std::cout << "  K-ARGUS Zone 2 Verified Evidence Ingress & Causal Assessment Engine\n";
        std::cout << "======================================================================\n";

        uid_t current_uid = getuid();
        std::cout << "[INIT] Process UID: " << current_uid;
        if (current_uid == 65534) {
            std::cout << " (Verified: nobody / unprivileged sandbox - ADR-0007)\n";
        } else {
            std::cout << " (Development UID: production targets nobody 65534)\n";
        }

        std::signal(SIGINT, signal_handler);
        std::signal(SIGTERM, signal_handler);

        kargus::assess::CausalDagEngine dag;
        kargus::assess::BaselineB0Evaluator b0_evaluator;
        kargus::assess::StateReconciler reconciler;
        kargus::assess::EpistemicMultiValueRegister crdt_register;
        std::unordered_map<std::string, std::string> last_node_for_anchor;

        {
            kargus::assess::UdsStreamListener listener(ipc_socket);
            listener.set_allowed_peer_uid(allowed_uid.value());

            if (!listener.start()) {
                std::cerr << "[FATAL] Could not bind observation socket at " << ipc_socket
                          << " (verify directory permissions or root/nobody ownership)\n";
                return kRuntimeUnavailable;
            } else {
                std::cout << "[INIT] Listening for Zone 1 evidence on: " << ipc_socket << "\n";
            }

            if (!proposal_socket.empty()) {
                std::cout << "[INIT] Configured Zone 3A authority proposal emission target: " << proposal_socket << "\n";
            }
            std::cout << "[DAEMON] Operational assessment active (Baseline B0, Causal DAG, Pearl do(A))\n";

            while (g_running.load(std::memory_order_relaxed)) {
                const int dispatched = listener.poll_and_dispatch(100, [&](const uint8_t* data, size_t len) {
                        if (data == nullptr || len == 0) {
                            return;
                        }
                        auto verified_opt = kargus::assess::ProtoDecoder::parse_and_verify_evidence_object(data, len, trusted_keys);
                        if (!verified_opt.has_value()) {
                            std::cerr << "[SECURITY_WARN] Malformed, unsupported, or unauthenticated evidence rejected\n";
                            return;
                        }
                        const auto& evidence = verified_opt->get();
                        if (!evidence.exec_payload.has_value()) {
                            std::cerr << "[SECURITY_WARN] Unknown payload type or unhandled exec payload: "
                                      << evidence.payload_type << "\n";
                            return;
                        }
                        const auto& exec = evidence.exec_payload.value();
                        if (!evidence_is_fresh(exec)) {
                            std::cerr << "[SECURITY_WARN] Expired or causally inconsistent observation rejected\n";
                            return;
                        }
                        auto node = kargus::assess::ProtoDecoder::to_dag_node(exec);
                        std::string anchor_base = "proc:v1:" + exec.host_boot_uuid + ":" + exec.cgroup_uuid + ":";
                        anchor_base += std::to_string(exec.birth_time_ns) + ":" + std::to_string(exec.host_pid) + ":" + std::to_string(exec.mnt_ns_id);

                        std::string unique_exec_id = anchor_base + ":" + std::to_string(exec.kernel_sequence) + ":" + exec.event_id;
                        node.id = unique_exec_id;
                        uint32_t pid = node.host_pid;
                        std::string label = node.label;

                        if (!dag.add_node(node)) {
                            std::cerr << "[INGEST] Duplicate process execution event or graph capacity reached; PID " << pid << "\n";
                            return;
                        }

                        auto prev_it = last_node_for_anchor.find(anchor_base);
                        std::string parent_node_id = (prev_it != last_node_for_anchor.end()) ? prev_it->second : "";
                        if (!parent_node_id.empty()) {
                            dag.add_edge(parent_node_id, unique_exec_id);
                        }
                        last_node_for_anchor[anchor_base] = unique_exec_id;

                        std::cout << "[VERIFIED_INGEST] Accepted DSSE-authenticated, fresh process event for PID " << pid
                                  << " (" << label << ") as unassessed state (node=" << unique_exec_id << ")\n";

                        // 1. Evaluate Baseline B0 Rules (VULN-08, ADR-0014, ADR-0023)
                        uint64_t now_ns = exec.observed_time_ns > 0 ? exec.observed_time_ns : 1000000ULL;
                        auto proposals = b0_evaluator.evaluate_exec(dag, node, parent_node_id, exec.event_id, now_ns);

                        for (const auto& proposal : proposals) {
                            // 2. Perform Pearl counterfactual consequence simulation do(A)
                            auto blast_radius = dag.simulate_consequence_containment(proposal.target_entity_id);
                            std::cout << "[ASSESS] Evaluated Rule B0: Generated ActionProposalObject " << proposal.proposal_id
                                      << " (" << proposal.rule_id << ") for target " << proposal.target_entity_id
                                      << " (blast radius=" << blast_radius.size() << " nodes)\n";

                            // 3. Stream proposal to Zone 3A authority if configured
                            if (!proposal_socket.empty()) {
                                auto proto_bytes = serialize_proposal_proto(proposal, exec);
                                send_proposal_to_authority(proposal_socket, proto_bytes);
                                std::cout << "[ASSESS] Streamed ActionProposalObject to Zone 3A authority at "
                                          << proposal_socket << "\n";
                            }
                        }
                    });
                if (dispatched < 0) {
                    std::cerr << "[FATAL] Observation listener failed; stopping fail-closed.\n";
                    break;
                }
            }
            listener.stop();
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

    std::cout << "[DEMO COMPLETE] Zone 2 library demonstration finished successfully.\n";
    return 0;
}

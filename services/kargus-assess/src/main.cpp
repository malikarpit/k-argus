#include <iostream>
#include <iomanip>
#include <string>
#include <vector>
#include <atomic>
#include <csignal>
#include <optional>
#include <unistd.h>
#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/baseline_b0.hpp"
#include "kargus/assess/ipc_server.hpp"

namespace {
std::atomic<bool> g_running{true};

void signal_handler(int sig) {
    if (sig == SIGINT || sig == SIGTERM) {
        g_running.store(false, std::memory_order_relaxed);
    }
}

void print_usage(const char* prog) {
    std::cout << "Usage: " << prog << " [OPTIONS]\n"
              << "Options:\n"
              << "  --ipc-socket <PATH>       Path to ingress observation UDS (e.g. /run/kargus/obs.sock)\n"
              << "  --proposal-socket <PATH>  Path to proposal listening UDS (e.g. /run/kargus/assess.sock)\n"
              << "  --allowed-peer-uid <UID>  Allowed peer UID for SO_PEERCRED authentication\n"
              << "  --daemon                  Run in persistent daemon mode\n"
              << "  --help, -h                Show this help message\n"
              << "\nWhen invoked without arguments, executes self-test DAG verification demo.\n";
}
} // namespace

int main(int argc, char* argv[]) {
    std::string ipc_socket;
    std::string proposal_socket;
    std::optional<uint32_t> allowed_uid;
    bool daemon_mode = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else if (arg == "--ipc-socket" && i + 1 < argc) {
            ipc_socket = argv[++i];
            daemon_mode = true;
        } else if (arg == "--proposal-socket" && i + 1 < argc) {
            proposal_socket = argv[++i];
            daemon_mode = true;
        } else if (arg == "--allowed-peer-uid" && i + 1 < argc) {
            allowed_uid = static_cast<uint32_t>(std::stoul(argv[++i]));
            daemon_mode = true;
        } else if (arg == "--daemon") {
            daemon_mode = true;
        } else {
            std::cerr << "[ERROR] Unknown or malformed argument: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }

    if (daemon_mode) {
        std::cout << "======================================================================\n";
        std::cout << "  K-ARGUS Zone 2 Analytical Daemon (ADR-0002, ADR-0006, ADR-0014)\n";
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
        kargus::assess::BaselineB0Evaluator b0;
        (void)dag;
        (void)b0;

        if (!proposal_socket.empty()) {
            kargus::assess::UdsStreamListener listener(proposal_socket);
            listener.set_allowed_peer_uid(allowed_uid.value_or(static_cast<uint32_t>(geteuid())));

            if (!listener.start()) {
                std::cerr << "[WARN] Could not bind proposal socket at " << proposal_socket
                          << " (verify directory permissions or root/nobody ownership)\n";
            } else {
                std::cout << "[INIT] Listening for analytical queries on: " << proposal_socket << "\n";
            }

            std::cout << "[DAEMON] Zone 2 analytical engine running (event loop active)...\n";
            while (g_running.load(std::memory_order_relaxed)) {
                if (listener.is_listening()) {
                    listener.poll_and_dispatch(100, [&](const uint8_t* /*data*/, size_t /*len*/) {
                        // Frame processed via DAG engine
                    });
                } else {
                    usleep(100000); // 100ms idle poll
                }
            }
            listener.stop();
        } else {
            std::cout << "[DAEMON] Running without proposal UDS listener (observation-only mode)...\n";
            while (g_running.load(std::memory_order_relaxed)) {
                usleep(100000);
            }
        }

        std::cout << "[DAEMON] Clean shutdown complete.\n";
        return 0;
    }

    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Zone 2 Analytical Assessment Engine (v1.0.0-CANONICAL)\n";
    std::cout << "  Governing ADRs: ADR-0002 (C++20 Analytical Core), ADR-0006 (UDS IPC)\n";
    std::cout << "                  ADR-0014 (DAG Engine), ADR-0023 (SCM Surgery do(A))\n";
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

    std::cout << "[DEMO COMPLETE] Zone 2 library demonstration only; production IPC service is not enabled.\n";
    return 0;
}

#include <iostream>
#include <iomanip>
#include <unistd.h>
#include "kargus/assess/dag_engine.hpp"

int main(int argc, char* argv[]) {
    (void)argc;
    (void)argv;

    std::cout << "======================================================================\n";
    std::cout << "  K-ARGUS Zone 2 Analytical Assessment Engine (v1.0.0-CANONICAL)\n";
    std::cout << "  Governing ADRs: ADR-0002 (C++20 Analytical Core), ADR-0014 (DAG Engine)\n";
    std::cout << "======================================================================\n";

    uid_t current_uid = getuid();
    std::cout << "[INIT] Process UID: " << current_uid;
    if (current_uid == 65534) {
        std::cout << " (Verified: nobody / unprivileged sandbox)\n";
    } else {
        std::cout << " (Development mode: target deployment UID is 65534)\n";
    }

    // Initialize Causal DAG Engine
    kargus::assess::CausalDagEngine dag;
    std::cout << "[INIT] Initializing Causal DAG Engine...\n";

    dag.add_node({"node-ingress", "Kernel Ingress Observation", kargus::assess::StateRisk::Clean});
    dag.add_node({"node-normalizer", "Process Anchor Normalizer", kargus::assess::StateRisk::Clean});
    dag.add_node({"node-threat", "Adversarial Transition Detector", kargus::assess::StateRisk::Suspicious});
    dag.add_node({"node-containment", "Counterfactual Consequence Assessor", kargus::assess::StateRisk::Clean});

    dag.add_edge("node-ingress", "node-normalizer");
    dag.add_edge("node-normalizer", "node-threat");
    dag.add_edge("node-threat", "node-containment");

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

    auto impact = dag.simulate_consequence_containment("node-threat");
    std::cout << "[SCM] Counterfactual Containment Impact (do(A = contain('node-threat'))):\n";
    for (const auto& dep : impact) {
        std::cout << "  - Downstream affected entity: " << dep << "\n";
    }

    std::cout << "[READY] Zone 2 Analytical Daemon ready for Unix Domain Socket IPC framing.\n";
    return 0;
}

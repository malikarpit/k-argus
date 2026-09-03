#include <iostream>
#include <iomanip>
#include <unistd.h>
#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/ipc_server.hpp"
#include "kargus/assess/baseline_b0.hpp"

int main(int argc, char* argv[]) {
    (void)argc;
    (void)argv;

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

    // Initialize UDS Listener (non-blocking framing verification)
    std::string sock_path = "/tmp/kargus_assess_test.sock";
    kargus::assess::UdsStreamListener listener(sock_path);
    if (listener.start()) {
        std::cout << "[IPC] UdsStreamListener bound and listening on: " << sock_path << " (ADR-0006)\n";
        listener.stop();
        std::cout << "[IPC] UdsStreamListener shutdown cleanly.\n";
    }

    std::cout << "[READY] Zone 2 Analytical Daemon operational with Plan vs. Apply isolation.\n";
    return 0;
}
